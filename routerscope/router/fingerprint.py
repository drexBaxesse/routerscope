"""Run the data-only detection files in fingerprints/. GET requests only, no logins."""
import http.client
import re
import tomllib
from importlib import resources

from routerscope.router import hardware, probe

FIELDS = {"model": hardware.MODEL, "hardware": hardware.HARDWARE,
          "firmware": hardware.FIRMWARE}


def check(item: dict) -> dict:
    """Reject a definition that could do more than read a page."""
    path = item["path"]
    if not path.startswith("/") or path.startswith("//") or "?" in path \
            or probe.UNSAFE.search(path):
        raise ValueError(f"unsafe path {path!r}")
    if set(item["fields"]) - set(FIELDS):
        raise ValueError(f"unknown field in {item['name']}")
    for pattern in (item["require"], *item["fields"].values()):
        if re.compile(pattern).groups != 1 and pattern != item["require"]:
            raise ValueError(f"pattern needs exactly one group: {pattern}")
    return item


def load() -> list[dict]:
    folder = resources.files("routerscope.router") / "fingerprints"
    return [check(tomllib.loads(f.read_text(encoding="utf-8")))
            for f in sorted(folder.iterdir(), key=lambda f: f.name)
            if f.name.endswith(".toml")]


def match(item: dict, body: str) -> list[tuple[str, str]]:
    if not re.search(item["require"], body):
        return []
    found = []
    for key, pattern in item["fields"].items():
        if hit := re.search(pattern, body):
            if value := " ".join(hit[1].split())[:60]:
                found.append((FIELDS[key], value))
    return found


def detect(base: str) -> list[tuple[str, str, str]]:
    """Return (name, value, source) from one web service, e.g. http://192.168.1.1:80."""
    results = []
    for item in load():
        url = base + item["path"]
        try:
            # 403 is included: LuCI serves its login page, with the version, that way.
            status, _, body = probe._open(url)
        except (OSError, ValueError, http.client.HTTPException):
            continue
        if status in (200, 403):
            results += [(n, v, f"stated by {url} ({item['name']})")
                        for n, v in match(item, body)]
    return results
