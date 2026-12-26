import json

from routerscope.core import audit
from routerscope.core.models import NetworkInfo
from routerscope.devices import announce, scan
from routerscope.discovery.network import parse_routes
from routerscope.history import store
from routerscope.privacy import checks
from routerscope.utils.command import CommandError


def test_avahi_and_multipath():
    line = "=;eth0;IPv4;Printer;_ipp._tcp;local;p.local;192.168.1.9;631;"
    assert "192.168.1.9" in announce.parse_avahi(line)
    text = '[{"dst":"default","nexthops":[{"gateway":"192.168.1.1","dev":"eth0"}]}]'
    assert parse_routes(text, 4)[0].gateway == "192.168.1.1"


def test_history_changes(tmp_path):
    db = tmp_path / "h.db"
    assert store.record("n", {"a": "1"}, [], db)[0] == []
    changes, rows = store.record("n", {"b": "2"}, ["x"], db)
    assert len(changes) == 3 and len(rows) == 2


def test_privacy():
    titles = [f.title for f in checks.assess(["8.8.8.8"], "", [80], True)]
    assert len(titles) == 4
    assert checks.assess(["192.168.1.1"], "WPA2", [443], False) == []


def test_full_pipeline(monkeypatch, tmp_path):
    def missing(*a):
        raise CommandError("not installed")

    monkeypatch.setattr(audit.scan, "discover", lambda *a: [scan.Device("192.168.1.9")])
    monkeypatch.setattr(audit.announce, "mdns", missing)
    monkeypatch.setattr(audit.announce, "ssdp", lambda own: {"192.168.1.7": {"SSDP demo"}})
    monkeypatch.setattr(audit.checks, "wifi_security", missing)
    record = store.record
    monkeypatch.setattr(audit.store, "record", lambda *a: record(*a, tmp_path / "h.db"))
    monkeypatch.setattr(audit.Path, "home", lambda: tmp_path)
    path, _, _ = audit.run_audit(NetworkInfo(), ("192.168.1.0/24", "eth0", "192.168.1.2"))
    data = json.loads(path.with_suffix(".json").read_text())
    assert ["mDNS", "failed: not installed"] in data["sections"]["Module status"]
    assert path.exists() and path.with_suffix(".html").exists()
