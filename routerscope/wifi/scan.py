"""Nearby access points from NetworkManager, with cautious interpretation."""
import re
from dataclasses import asdict, dataclass, replace

from routerscope.core.models import Finding
from routerscope.router import oui
from routerscope.utils.command import CommandError, run
from routerscope.utils.mac import relation
from routerscope.wifi import survey


@dataclass(frozen=True)
class AccessPoint:
    in_use: bool
    bssid: str
    ssid: str
    channel: int
    frequency: int  # MHz
    signal: int     # NetworkManager quality 0-100, not dBm
    security: str
    vendor: str = ""
    width: int = 0             # MHz; 0 = unknown
    dbm: int | None = None     # measured by iw, never derived from the percentage

    @property
    def band(self) -> str:
        return "2.4 GHz" if self.frequency < 3000 else \
            "5 GHz" if self.frequency < 5925 else "6 GHz"

    def row(self) -> dict:
        return asdict(self)


def parse(text: str) -> list[AccessPoint]:
    result = []
    for line in text.splitlines():
        f = [re.sub(r"\\(.)", r"\1", x) for x in re.split(r"(?<!\\):", line)]
        if len(f) != 7:
            continue
        try:
            result.append(AccessPoint(f[0] == "*", f[1].lower(), f[2], int(f[3]),
                                      int(f[4].split()[0]), int(f[5]), f[6]))
        except (ValueError, IndexError):
            continue
    return result


def radio_details(text: str) -> dict[str, dict]:
    """Channel width and dBm per BSSID from 'iw dev X scan dump'."""
    found = {}
    for block in re.split(r"^BSS ", text, flags=re.M)[1:]:
        if not (bssid := re.match(r"[0-9a-f:]{17}", block)):
            continue
        signal = re.search(r"^\s*signal:\s*(-\d+)", block, re.M)
        vht = re.search(r"VHT operation:.*?channel width: (\d)", block, re.S)
        width = 0  # unknown unless the beacon says
        if "HT operation:" in block:
            width = 40 if re.search(r"secondary channel offset: (above|below)", block) else 20
        if vht and vht[1] != "0":
            width = 80 if vht[1] == "1" else 160
        found[bssid[0]] = {"width": width, "dbm": int(signal[1]) if signal else None}
    return found


def collect(rescan: bool = False) -> list[AccessPoint]:
    text = run(["nmcli", "-t", "-f", "IN-USE,BSSID,SSID,CHAN,FREQ,SIGNAL,SECURITY",
                "device", "wifi", "list", "--rescan", "yes" if rescan else "no"], timeout=30)
    details: dict[str, dict] = {}
    try:
        for name in survey.interfaces():
            details |= radio_details(run(["iw", "dev", name, "scan", "dump"]))
    except CommandError:
        pass  # widths and dBm stay unknown
    return [replace(a, vendor=oui.lookup(a.bssid)[0] or "", **details.get(a.bssid, {}))
            for a in parse(text)]


def overlaps(a: AccessPoint, b: AccessPoint) -> bool:
    """Estimated from channel plan only; this is not measured airtime."""
    if a.band != b.band:
        return False
    if a.band == "2.4 GHz":
        return abs(a.frequency - b.frequency) < 25
    return abs(a.frequency - b.frequency) < (max(a.width, 20) + max(b.width, 20)) / 2


def channel_table(points: list[AccessPoint]) -> list[list[str]]:
    rows = [["SSID / BSSID", "Band", "Channel / MHz", "Width", "Signal", "Security",
             "Same channel", "Partial overlap"]]
    for p in sorted(points, key=lambda x: (x.frequency, x.bssid)):
        others = [o for o in points if o.bssid != p.bssid]
        same = sum(o.frequency == p.frequency for o in others)
        partial = sum(overlaps(p, o) and o.frequency != p.frequency for o in others)
        rows.append([f"{p.ssid or '(hidden)'} {p.bssid}", p.band,
                     f"{p.channel} / {p.frequency}", f"{p.width} MHz" if p.width else "unknown",
                     f"{p.dbm} dBm" if p.dbm is not None else f"{p.signal}% (NM quality)",
                     p.security or "open", str(same), str(partial)])
    return rows


def groups(points: list[AccessPoint]) -> list[list[str]]:
    """SSIDs with several BSSIDs. A shared name alone does not prove a repeater."""
    rows = [["SSID", "BSSIDs", "Interpretation", "Confidence"]]
    for ssid in sorted({p.ssid for p in points if p.ssid}):
        same = [p for p in points if p.ssid == ssid]
        if len(same) < 2:
            continue
        if all(relation(same[0].bssid, p.bssid) in ("identical", "adjacent") for p in same):
            text, level = "similar addresses: likely radios of one device", "SUSPECTED"
        else:
            text, level = "separate radios, mesh, repeater or another network", "UNKNOWN"
        rows.append([ssid, " ".join(p.bssid for p in same), text, level])
    return rows


def channel_load(points: list[AccessPoint]) -> list[list[str]]:
    rows = [["Your AP", "Channel", "Other APs overlapping (from scan)"]]
    for own in (p for p in points if p.in_use):
        others = [p for p in points if p.bssid != own.bssid and (
            abs(p.channel - own.channel) < 5 if own.frequency < 3000
            else p.frequency == own.frequency)]
        rows.append([own.ssid or own.bssid, str(own.channel), str(len(others))])
    return rows


def findings(points: list[AccessPoint]) -> list[Finding]:
    """Only networks this computer is connected to are assessed."""
    out = []
    for p in points:
        if not p.in_use:
            continue
        security = p.security.strip(" -")
        if not security or "WEP" in security or security == "WPA1":
            out.append(Finding(
                "HIGH", "CONFIRMED", "Weak or open Wi-Fi security", security or "open",
                "Use WPA3, or WPA2 with AES.", p.ssid or p.bssid, "Configuration weakness",
                "NetworkManager scan", "Nearby devices may read or join the network."))
    return out
