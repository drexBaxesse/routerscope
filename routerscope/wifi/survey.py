"""Measured Wi-Fi surveys and heatmaps. Unmeasured areas stay blank."""
import csv
import json
import math
import os
import re
import time
from collections import Counter
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

from PIL import Image, ImageDraw

from routerscope.utils.command import CommandError, run

FIELDS = ["time", "x", "y", "dbm", "ssid", "bssid", "channel", "freq", "width", "source"]
FOLDER = Path.home() / ".local/share/routerscope/surveys"
FORMATS = {".png": "PNG", ".jpg": "JPEG", ".jpeg": "JPEG", ".webp": "WEBP"}
MAX_PIXELS = 40_000_000


class SurveyError(ValueError):
    """A problem the user can fix; the message says how."""


# --- wireless hardware --------------------------------------------------------
def channel_of(freq: int) -> str:
    if freq == 2484:
        return "14"
    for low, high, base in ((2412, 2472, 2407), (5160, 5885, 5000), (5955, 7115, 5950)):
        if low <= freq <= high:
            return str((freq - base) // 5)
    return ""


def interfaces() -> list[str]:
    """Wireless interfaces in managed mode. Raises CommandError without iw."""
    found, name = [], ""
    for line in run(["iw", "dev"]).splitlines():
        words = line.split()
        if words[:1] == ["Interface"]:
            name = words[1]
        elif words[:2] == ["type", "managed"] and name:
            found.append(name)
    return found


def parse_link(text: str) -> dict:
    bssid = re.search(r"Connected to ([0-9a-f:]{17})", text)
    signal = re.search(r"signal:\s*(-\d+) dBm", text)
    if not bssid or not signal:
        raise ValueError("not connected to Wi-Fi, or no signal value reported")
    ssid = re.search(r"SSID: (.*)", text)
    freq = re.search(r"freq: (\d+)", text)
    value = freq[1] if freq else ""
    return {"bssid": bssid[1], "dbm": int(signal[1]), "ssid": ssid[1] if ssid else "",
            "freq": value, "channel": channel_of(int(value or 0)), "source": "iw link"}


def parse_scan(text: str, max_age_ms: int = 15000) -> list[dict]:
    """Parse 'iw dev X scan dump'; stale entries are dropped."""
    rows = []
    for block in re.split(r"^BSS ", text, flags=re.M)[1:]:
        bssid = re.match(r"[0-9a-f:]{17}", block)
        signal = re.search(r"^\s*signal:\s*(-\d+(?:\.\d+)?) dBm", block, re.M)
        age = re.search(r"last seen:\s*(\d+) ms ago", block)
        if not bssid or not signal or not age or int(age[1]) > max_age_ms:
            continue
        ssid = re.search(r"^\s*SSID: (.*)$", block, re.M)
        freq = re.search(r"^\s*freq: (\d+)", block, re.M)
        value = freq[1] if freq else ""
        rows.append({"bssid": bssid[0], "dbm": round(float(signal[1])),
                     "ssid": ssid[1] if ssid else "", "freq": value,
                     "channel": channel_of(int(value or 0)), "source": "iw scan"})
    return rows


def capture(interface: str = "", wait: float = 4.0) -> list[dict]:
    """Real dBm readings here: the connected AP plus recently scanned ones."""
    try:
        names = [interface] if interface else interfaces()
    except CommandError as exc:
        raise SurveyError(f"Cannot measure automatically: {exc}. Install 'iw' or enter "
                          "a value by hand.") from exc
    if not names:
        raise SurveyError("No wireless adapter found (Ethernet-only system?). Enter values "
                          "read from another device by hand.")
    try:
        run(["nmcli", "device", "wifi", "rescan", "ifname", names[0]], timeout=15)
        time.sleep(wait)
    except CommandError:
        pass  # rescans are rate limited; recent results may still be usable
    rows: dict[str, dict] = {}
    problems = []
    for command, parser in ((["scan", "dump"], parse_scan),
                            (["link"], lambda t: [parse_link(t)])):
        try:
            for row in parser(run(["iw", "dev", names[0], *command])):
                rows[row["bssid"]] = row  # the live link value wins
        except (CommandError, ValueError) as exc:
            problems.append(str(exc))
    if not rows:
        raise SurveyError("No signal value could be read: " + "; ".join(problems or
                          ["no access point seen recently"]))
    return list(rows.values())


# --- storage ------------------------------------------------------------------
def append(path: Path, x: int, y: int, readings: list[dict]) -> None:
    if any(not -120 <= r["dbm"] <= 0 for r in readings):
        raise SurveyError("signal must be between -120 and 0 dBm")
    stamp = datetime.now().astimezone().isoformat(timespec="seconds")
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    old = _read(path)
    _write(path, old + [{**{k: "" for k in FIELDS}, **r, "time": stamp, "x": x, "y": y}
                        for r in readings])


def _read(path: Path) -> list[dict]:
    if not path.exists():
        return []
    with open(path, newline="") as handle:
        return [{k: row.get(k) or "" for k in FIELDS} for row in csv.DictReader(handle)]


def _write(path: Path, rows: list[dict]) -> None:
    temporary = path.with_suffix(".tmp")
    with open(os.open(temporary, os.O_CREAT | os.O_TRUNC | os.O_WRONLY, 0o600), "w",
              newline="") as handle:
        writer = csv.DictWriter(handle, FIELDS)
        writer.writeheader()
        writer.writerows(rows)
    temporary.replace(path)


def add(path: Path, x: int, y: int, interface: str = "", dbm: int | None = None,
        bssid: str = "manual") -> dict:
    """Measure the connected AP with iw, or record a value the user supplies."""
    if dbm is None:
        row = parse_link(run(["iw", "dev", interface, "link"]))
    else:
        row = {"dbm": dbm, "bssid": bssid, "source": "manual"}
    append(path, x, y, [row])
    return row


def load_floorplan(path: str | Path) -> Image.Image:
    """Validate and open a floor plan, with a helpful message on failure."""
    file = Path(path).expanduser()
    hint = "Give the full path of a PNG, JPG or WebP image, e.g. ~/Pictures/home.png"
    try:
        if not file.is_file():
            raise SurveyError(f"No file at '{path}'. {hint}")
        if file.suffix.lower() not in FORMATS:
            raise SurveyError(f"'{file.name}' is not a supported type. {hint}")
        with Image.open(file) as image:
            if image.format not in FORMATS.values():
                raise SurveyError(f"'{file.name}' is not really a PNG, JPG or WebP image.")
            if image.width * image.height > MAX_PIXELS:
                raise SurveyError("The image is over 40 megapixels; resize it first.")
            return image.convert("RGB")
    except (OSError, Image.DecompressionBombError) as exc:
        raise SurveyError(f"Cannot read '{path}': {exc}") from exc


@dataclass(frozen=True)
class Survey:
    name: str
    folder: Path

    @property
    def data(self) -> Path:
        return self.folder / f"{self.name}.csv"

    @property
    def meta(self) -> Path:
        return self.folder / f"{self.name}.json"

    @property
    def floorplan(self) -> Path | None:
        path = self.folder / f"{self.name}.floorplan.png"
        return path if path.is_file() else None

    def set_floorplan(self, source: str | Path) -> None:
        image = load_floorplan(source)
        if self.floorplan and self.rows():
            raise SurveyError("This survey has measurements tied to its floor plan. "
                              "Create a new survey for a different image.")
        if any(int(r["x"]) >= image.width or int(r["y"]) >= image.height for r in self.rows()):
            raise SurveyError("Saved points fall outside this image; it is the wrong plan.")
        self.folder.mkdir(parents=True, exist_ok=True, mode=0o700)
        target = self.folder / f"{self.name}.floorplan.png"
        image.save(target)
        target.chmod(0o600)
        self.meta.write_text(json.dumps({"source": str(source)}))
        self.meta.chmod(0o600)

    def rows(self) -> list[dict]:
        return _read(self.data)

    def size(self) -> tuple[int, int]:
        if not self.floorplan:
            raise SurveyError("This survey has no floor plan yet.")
        with Image.open(self.floorplan) as image:
            return image.size

    def add(self, x: int, y: int, readings: list[dict]) -> None:
        width, height = self.size()
        if not (0 <= x < width and 0 <= y < height):
            raise SurveyError(f"({x}, {y}) is outside the {width}x{height} floor plan.")
        append(self.data, x, y, readings)

    def undo(self) -> bool:
        rows = self.rows()
        if not rows:
            return False
        last = (rows[-1]["time"], rows[-1]["x"], rows[-1]["y"])
        _write(self.data, [r for r in rows if (r["time"], r["x"], r["y"]) != last])
        return True

    def summary(self, weak: int = -70, reach: float = 0.12) -> list[list[str]]:
        """Facts about what was measured, and how much of the plan was not."""
        rows = self.rows()
        out = [["Item", "Value"], ["Survey", self.name]]
        try:
            out.append(["Floor plan", Path(json.loads(self.meta.read_text())["source"]).name])
        except (OSError, ValueError, KeyError):
            out.append(["Floor plan", "not recorded"])
        if not rows:
            return out + [["Missing data", "no measurements; add them with menu option 5"]]
        points = sorted({(int(r["x"]), int(r["y"])) for r in rows})
        strongest = {p: max(int(r["dbm"]) for r in rows
                            if (int(r["x"]), int(r["y"])) == p) for p in points}
        values = [int(r["dbm"]) for r in rows]
        radios = sorted({f"{r['ssid'] or '?'} {r['bssid']}" for r in rows})
        times = sorted(r["time"] for r in rows)
        out += [["Measurement points", str(len(points))], ["Readings", str(len(rows))],
                ["Access points measured", str(len({r['bssid'] for r in rows}))],
                ["SSIDs and BSSIDs", "; ".join(radios)],
                ["RSSI min / max / average (all readings)",
                 f"{min(values)} / {max(values)} / {sum(values) / len(values):.0f} dBm"],
                ["Strongest signal per point",
                 f"good {sum(v >= weak + 12 for v in strongest.values())}, fair "
                 f"{sum(weak <= v < weak + 12 for v in strongest.values())}, weak "
                 f"{sum(v < weak for v in strongest.values())}"],
                ["First / last measurement", f"{times[0]} / {times[-1]}"]]
        if self.floorplan:
            width, height = self.size()
            grid = [(width * (i + .5) / 40, height * (j + .5) / 40)
                    for i in range(40) for j in range(40)]
            far = sum(all(math.hypot(x - px, y - py) > reach * width for px, py in points)
                      for x, y in grid)
            out.append(["Image area with no nearby measurement", f"{far / len(grid):.0%}"])
        limits = "Interpolation ignores walls. Values describe only the times measured."
        if any(r["source"] == "manual" for r in rows):
            limits += " Some values were typed by hand."
        return out + [["Limitations", limits]]

    def radios(self) -> list[str]:
        """BSSIDs, most measured first."""
        return [b for b, _ in Counter(r["bssid"] for r in self.rows()).most_common()]

    def render(self, output: Path, weak: int = -70, radio: str = "", **options) -> str:
        if not self.floorplan:
            raise SurveyError("This survey has no floor plan yet.")
        return render(self.data, self.floorplan, output, weak, radio, **options)


def open_survey(name: str, folder: Path | None = None) -> Survey:
    if not re.fullmatch(r"[\w][\w -]{0,47}", name):
        raise SurveyError("Use 1-48 letters, digits, spaces, '-' or '_' for the name.")
    return Survey(name, folder or FOLDER)


def surveys(folder: Path | None = None) -> list[Survey]:
    folder = folder or FOLDER
    names = {p.stem for p in folder.glob("*.csv")} | {p.stem for p in folder.glob("*.json")}
    return [Survey(n, folder) for n in sorted(names)]


def measurements(folder: Path | None = None) -> list[dict]:
    """Every stored survey point, tagged with its survey name."""
    return [{"survey": s.name, **r} for s in surveys(folder) for r in s.rows()]


# --- rendering ------------------------------------------------------------------
def colour(dbm: float, weak: int) -> tuple[int, int, int, int]:
    if dbm < weak:
        return (210, 50, 50, 120)
    return (230, 190, 40, 120) if dbm < weak + 12 else (50, 160, 80, 120)


def interpolate(points, x: float, y: float, reach: float, power: float = 2.0,
                method: str = "idw") -> float | None:
    """Estimate from measurements within reach; None where nothing is near."""
    near = [(math.hypot(px - x, py - y), v) for px, py, v in points]
    near = [(d, v) for d, v in near if d <= reach]
    if not near:
        return None
    if method == "nearest":
        return min(near)[1]
    weights = [1 / max(d, 1) ** power for d, _ in near]
    return sum(w * v for w, (_, v) in zip(weights, near)) / sum(weights)


def render(path: Path, floorplan: Path, output: Path, weak: int = -70, radio: str = "",
           reach: float = 0.12, power: float = 2.0, method: str = "idw") -> str:
    rows = _read(path)
    if not rows:
        raise SurveyError("survey has no measurements: add points first")
    if method not in ("idw", "nearest") or not 0 < reach <= 1 or not 0 < power <= 6:
        raise SurveyError("method is idw or nearest; reach 0-1; power 0-6")
    counts = Counter(r["bssid"] for r in rows)
    bssid = radio or counts.most_common(1)[0][0]  # never mix radios
    if bssid not in counts:
        raise SurveyError(f"no measurements for {bssid}; surveyed: {', '.join(counts)}")
    chosen = [r for r in rows if r["bssid"] == bssid]
    points = [(int(r["x"]), int(r["y"]), int(r["dbm"])) for r in chosen]
    base = load_floorplan(floorplan).convert("RGBA")
    if any(not (0 <= x < base.width and 0 <= y < base.height) for x, y, _ in points):
        raise SurveyError(f"a position is outside the {base.width}x{base.height} floor plan")
    step = max(base.width // 200, 1)
    layer = Image.new("RGBA", base.size)
    pen = ImageDraw.Draw(layer)
    for left in range(0, base.width, step):
        for top in range(0, base.height, step):
            value = interpolate(points, left, top, reach * base.width, power, method)
            if value is None:
                continue
            fill = colour(value, weak)
            if (left // step + top // step) % 6 == 0:  # hatching marks estimates
                fill = (*(c // 2 for c in fill[:3]), 150)
            pen.rectangle([left, top, left + step - 1, top + step - 1], fill=fill)
    result = Image.alpha_composite(base, layer)
    pen = ImageDraw.Draw(result)
    for x, y, value in points:
        pen.ellipse([x - 7, y - 7, x + 7, y + 7], fill=colour(value, weak)[:3],
                    outline="black", width=2)
        pen.text((x + 10, y - 6), f"{value} dBm", fill="black", stroke_width=2,
                 stroke_fill="white")
    ssid = next((r["ssid"] for r in chosen if r["ssid"]), "(name not recorded)")
    channel = next((r["channel"] for r in chosen if r["channel"]), "?")
    legend = [f"AP: {ssid}  {bssid}  channel {channel}",
              f"Green >= {weak + 12} dBm | Yellow {weak} to {weak + 11} | Red < {weak}",
              "Outlined dot: MEASURED. Hatched shading: ESTIMATE.",
              f"Blank: not measured. Method: {method}, reach {reach:.0%} of width."]
    page = Image.new("RGB", (max(base.width, 420), base.height + 70), "white")
    page.paste(result.convert("RGB"), (0, 0))
    pen = ImageDraw.Draw(page)
    for number, line in enumerate(legend):
        pen.text((8, base.height + 6 + 15 * number), line, fill="black")
    output.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    page.save(output, "PNG")
    os.chmod(output, 0o600)
    return f"{bssid}: {len(points)} point(s), {sum(v < weak for *_, v in points)} weak"
