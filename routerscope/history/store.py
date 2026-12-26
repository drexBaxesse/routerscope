"""Local SQLite history."""
import json
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path

from routerscope.database.db import DEFAULT, connect


def record(subnet: str, devices: dict[str, str], findings: list[str], path: Path = DEFAULT):
    """devices maps MAC (or IP if unknown) to IP. Return (changes, seen rows)."""
    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    with closing(connect(path)) as db, db:
        old = db.execute("SELECT devices, findings FROM audits WHERE subnet=? "
                         "ORDER BY id DESC LIMIT 1", (subnet,)).fetchone()
        db.execute("INSERT INTO audits(time, subnet, devices, findings) VALUES(?,?,?,?)",
                   (now, subnet, json.dumps(devices), json.dumps(findings)))
        for key, ip in devices.items():
            db.execute("INSERT INTO seen VALUES(?,?,?,?,?) ON CONFLICT(subnet, key) "
                       "DO UPDATE SET ip=excluded.ip, last=excluded.last",
                       (subnet, key, ip, now, now))
        rows = db.execute("SELECT key, ip, first, last FROM seen WHERE subnet=? ORDER BY ip",
                          (subnet,)).fetchall()
    changes = []
    if old:
        before, earlier = json.loads(old[0]), set(json.loads(old[1]))
        changes += [f"New since last audit: {k}" for k in devices.keys() - before.keys()]
        changes += [f"Not observed this time: {k}" for k in before.keys() - devices.keys()]
        changes += [f"IP changed: {k} {before[k]} -> {devices[k]}"
                    for k in devices.keys() & before.keys() if before[k] != devices[k]]
        changes += [f"New finding: {f}" for f in set(findings) - earlier]
        changes += [f"No longer reported: {f}" for f in earlier - set(findings)]
    return changes, rows


def audits(path: Path = DEFAULT) -> list[tuple]:
    with closing(connect(path)) as db:
        return db.execute("SELECT time, subnet, devices FROM audits ORDER BY id DESC "
                          "LIMIT 20").fetchall()
