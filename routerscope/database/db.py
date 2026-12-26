"""SQLite storage with ordered migrations and session comparison."""
import json
import sqlite3
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path

DEFAULT = Path.home() / ".local/share/routerscope/history.db"

MIGRATIONS = (
    # 1: the 1.0.0 tables, so existing history is kept
    """CREATE TABLE IF NOT EXISTS audits(id INTEGER PRIMARY KEY, time TEXT,
         subnet TEXT, devices TEXT, findings TEXT);
       CREATE TABLE IF NOT EXISTS seen(subnet TEXT, key TEXT, ip TEXT,
         first TEXT, last TEXT, PRIMARY KEY(subnet, key));""",
    # 2: detailed per-session records
    """CREATE TABLE sessions(id INTEGER PRIMARY KEY, time TEXT NOT NULL, subnet TEXT NOT NULL);
       CREATE TABLE records(session INTEGER NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
         kind TEXT NOT NULL, key TEXT NOT NULL, data TEXT NOT NULL);
       CREATE INDEX records_session ON records(session, kind);""",
)
KINDS = ("device", "router", "interface", "service", "vulnerability", "finding",
         "wifi", "wifi_measurement", "link", "config")


def connect(path: Path) -> sqlite3.Connection:
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    path.touch(mode=0o600, exist_ok=True)
    db = sqlite3.connect(path)
    db.execute("PRAGMA foreign_keys=ON")
    version = db.execute("PRAGMA user_version").fetchone()[0]
    if version > len(MIGRATIONS):
        db.close()
        raise sqlite3.DatabaseError("database was written by a newer RouterScope")
    for number, script in enumerate(MIGRATIONS[version:], version + 1):
        try:
            db.executescript(f"BEGIN;{script};PRAGMA user_version={number};COMMIT;")
        except sqlite3.Error:
            db.rollback()
            db.close()
            raise
    return db


def save(subnet: str, items: dict[str, dict[str, dict]], path: Path = DEFAULT) -> list[str]:
    """items maps kind -> key -> data. Return changes since the previous session."""
    if unknown := set(items) - set(KINDS):
        raise ValueError(f"unknown record kinds: {unknown}")
    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    with closing(connect(path)) as db, db:
        row = db.execute("SELECT id FROM sessions WHERE subnet=? ORDER BY id DESC LIMIT 1",
                         (subnet,)).fetchone()
        old: dict[tuple[str, str], str] = {}
        if row:
            old = {(k, key): data for k, key, data in db.execute(
                "SELECT kind, key, data FROM records WHERE session=?", row)}
        session = db.execute("INSERT INTO sessions(time, subnet) VALUES(?,?)",
                             (now, subnet)).lastrowid
        new = {(kind, key): json.dumps(data, sort_keys=True)
               for kind, entries in items.items() for key, data in entries.items()}
        db.executemany("INSERT INTO records VALUES(?,?,?,?)",
                       [(session, *k, v) for k, v in new.items()])
    if not row:
        return []
    watched = ("service", "router", "config")
    changes = [f"New {k}: {key}" for k, key in sorted(new.keys() - old.keys()) if k in watched]
    changes += [f"{k} not observed this time: {key}"
                for k, key in sorted(old.keys() - new.keys()) if k in watched]
    changes += [f"{k} changed: {key}" for k, key in sorted(new.keys() & old.keys())
                if k in watched and new[k, key] != old[k, key]]
    return changes


def randomised(mac: str) -> bool:
    """Locally administered MACs are often per-network privacy addresses."""
    return len(mac) > 1 and mac[1].lower() in "26ae"


def device_changes(subnet: str, current: dict[str, str], path: Path = DEFAULT,
                   depth: int = 8) -> list[list[str]]:
    """current maps IP -> MAC ('' if unknown). Call before saving this session.
    Rows are [status, device, detail]; absence never proves disconnection."""
    with closing(connect(path)) as db:
        ids = [r[0] for r in db.execute(
            "SELECT id FROM sessions WHERE subnet=? ORDER BY id DESC LIMIT ?", (subnet, depth))]
        sessions = []  # newest first: {ip: mac}
        for session in ids:
            data = [json.loads(r[0]) for r in db.execute(
                "SELECT data FROM records WHERE session=? AND kind='device'", (session,))]
            sessions.append({d["ip"]: d.get("mac", "") for d in data})
    if not sessions:
        return []
    rows: list[list[str]] = []
    macs = {m for s in sessions for m in s.values() if m}
    for ip, mac in sorted(current.items()):
        last_ip_of_mac = next((i for s in sessions for i, m in s.items()
                               if mac and m == mac and (":" in i) == (":" in ip)), None)
        earlier_mac = next((s[ip] for s in sessions if ip in s), None)
        if mac and mac in macs:
            if last_ip_of_mac and last_ip_of_mac != ip and last_ip_of_mac not in [
                    i for i, m in current.items() if m == mac and i != ip]:
                rows.append(["IP address changed", mac, f"{last_ip_of_mac} -> {ip}"])
        elif earlier_mac and mac and earlier_mac != mac:
            rows.append(["MAC address changed", ip,
                         f"{earlier_mac} -> {mac}; may be a different device"])
        elif earlier_mac is None:
            rows.append(["Newly observed", ip, mac or "MAC unknown"])
        if (not mac or randomised(mac)) and (mac not in macs):
            rows.append(["Uncertain identity", ip,
                         "randomised MAC" if mac else "no MAC address observed"])
    gone: dict[str, tuple[str, str]] = {}
    for s in sessions:
        for ip, mac in s.items():
            unseen = mac not in current.values() if mac else ip not in current
            if unseen and not (ip in current and not current[ip]):
                gone.setdefault(mac or ip, (ip, mac))
    for key, (ip, mac) in sorted(gone.items()):
        present = [key in (s.values() if mac else s) for s in sessions]
        missed = present.index(True) + 1
        if missed >= 3:
            status, detail = "Likely offline", f"not seen in the last {missed} audits"
        elif randomised(mac) or not all(present[present.index(True):]):
            status, detail = "Potentially sleeping", "seen intermittently or privacy MAC"
        else:
            status, detail = "Previously observed, not seen", f"missed {missed} audit(s)"
        rows.append([status, f"{ip} {mac}".strip(), detail])
    return rows
