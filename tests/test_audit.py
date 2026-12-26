"""Audit tests with fictional data."""
import pytest

from routerscope.devices import scan
from routerscope.reporting import pdf
from routerscope.router import probe
from routerscope.security import tls


def test_scope():
    assert probe.is_local("192.168.1.1")
    assert not any(map(probe.is_local, ["127.0.0.1", "192.0.2.1", "8.8.8.8"]))
    with pytest.raises(ValueError):
        scan.discover("8.8.8.0/24", "eth0", "8.8.8.8", [])


def test_findings_and_pdf(tmp_path):
    cert = {"Endpoint": "192.168.1.1:443", "Expires": "2000-01-01T00:00:00+00:00",
            "Verification": "FAILED: self-signed", "Signature": "sha256"}
    found = tls.findings([scan.Device("192.168.1.9", ports=[23])], [cert])
    assert [f.severity for f in found] == ["HIGH", "MEDIUM", "LOW"]
    path = tmp_path / "r.pdf"
    pdf.write(path, {"T": [["a"], ["<b> & " + "x" * 300]]}, "summary")
    assert path.read_bytes().startswith(b"%PDF")


def test_discovery_merges_sources(monkeypatch):
    neigh = ('[{"dst":"192.168.1.5","dev":"eth0","lladdr":"02:00:00:00:00:05"},'
             '{"dst":"fe80::5","dev":"eth0","lladdr":"02:00:00:00:00:05"}]')
    monkeypatch.setattr(scan, "run", lambda *a, **k: neigh)
    monkeypatch.setattr(scan, "_ping", lambda h: False)
    monkeypatch.setattr(scan, "_name", lambda h: "")
    monkeypatch.setattr(probe, "open_ports", lambda h: [])
    found = scan.discover("192.168.1.0/24", "eth0", "192.168.1.2", [])
    assert [d.ip for d in found] == ["192.168.1.2", "192.168.1.5"]
    assert found[1].ipv6 == ["fe80::5"]
