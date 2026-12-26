"""MAC vendor lookup in OUI databases installed on this system."""
import re
from functools import lru_cache
from pathlib import Path

DATABASES = (
    "/usr/share/hwdata/oui.txt",
    "/usr/share/ieee-data/oui.txt",
    "/usr/share/nmap/nmap-mac-prefixes",
)
LINE = re.compile(r"^([0-9A-F]{2}-?[0-9A-F]{2}-?[0-9A-F]{2})\s+(?:\(hex\)\s+)?(?!\(base)(.+)$")


@lru_cache(maxsize=8)
def _table(path: Path, modified: int, size: int) -> dict[str, str]:
    """Parse one database once; 'modified' and 'size' invalidate the cache."""
    table: dict[str, str] = {}
    for line in path.read_text(errors="replace").splitlines():
        if match := LINE.match(line.strip()):
            table.setdefault(match[1].replace("-", ""), match[2].strip())
    return table


def lookup(mac: str, paths=DATABASES) -> tuple[str | None, str]:
    """Return (vendor or None, explanation or database path)."""
    digits = re.sub(r"[^0-9A-Fa-f]", "", mac).upper()
    if len(digits) != 12:
        return None, "invalid MAC address"
    if int(digits[:2], 16) & 2:
        return None, "locally administered MAC (randomised or virtual): no vendor"
    for path in map(Path, paths):
        if not path.is_file():
            continue
        stat = path.stat()
        if vendor := _table(path, stat.st_mtime_ns, stat.st_size).get(digits[:6]):
            if vendor == "IEEE Registration Authority":
                return None, "small-block assignment: vendor not in this database"
            return vendor, str(path)
        return None, f"prefix not listed in {path}"
    return None, "no OUI database found (install the hwdata package)"
