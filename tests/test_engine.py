"""Credential-free engine. Simulated data only; no hardware or Internet."""
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Thread

import pytest

from routerscope.core import audit
from routerscope.core.models import NetworkInfo, Gateway, Service
from routerscope.devices import scan
from routerscope.discovery import infrastructure, wan
from routerscope.intelligence import vulnerabilities as v
from routerscope.router import probe
from routerscope.utils.command import CommandError
from routerscope.wifi import scan as wireless
from routerscope.wifi import survey

SSH = "cpe:2.3:a:openbsd:openssh:9.6:p1"


def rule(**bounds):
    return {"vulnerable": True, "criteria": "cpe:2.3:a:openbsd:openssh:*:*", **bounds}


def cve(number, *rules, operator="OR"):
    return {"cve": {"id": f"CVE-0000-{number:04}", "descriptions": [{"lang": "en", "value": "x"}],
                    "configurations": [{"operator": operator,
                                        "nodes": [{"cpeMatch": list(rules)}]}]}}


@pytest.fixture
def nvd(monkeypatch):
    records = [cve(1, rule(versionEndExcluding="9.8")),           # affected
               cve(2, rule(versionEndExcluding="7.4")),           # fixed long ago
               cve(3, rule(versionStartIncluding="9.8")),         # newer only
               cve(4),                                            # no version data
               cve(1, rule(versionEndExcluding="9.8"))]           # duplicate
    monkeypatch.setattr(v, "_get", lambda url: {"vulnerabilities": []} if url == v.KEV else
                        {"totalResults": 5, "vulnerabilities": records})


def test_version_ranges_and_dedup(nvd, tmp_path):
    assert v.update(SSH, tmp_path / "c.json") == 1
    found, status = v.match(SSH, tmp_path / "c.json", basis="banner")
    assert [f.title for f in found] == ["CVE-0000-0001"] and "out of 5" in status
    assert found[0].category == "Version match only"
    assert v.version_key("9.6") == v.version_key("9.6.0") < v.version_key("9.6p1")
    assert v.version_key("9.6p1") < v.version_key("9.6.1") < v.version_key("10.0")
    assert not v.affects(rule(versionEndIncluding="9.6"), SSH)  # 9.6p1 is later
    assert v.match("cpe:2.3:a:x:y:1", tmp_path / "c.json")[0] == []


def test_access_point_classification():
    devices = [scan.Device("192.168.1.1", "02:aa:bb:cc:dd:01"),
               scan.Device("192.168.1.3", "02:11:22:33:44:01", "TP-Link", ports=[80]),
               scan.Device("192.168.1.4", name="kitchen-phone")]
    found = infrastructure.identify(devices, {}, {"192.168.1.3": [
        ("web page", "TL-WA850RE Range Extender")]}, [], "192.168.1.1", set())
    assert [(a["ip"], a["role"], a["level"]) for a in found] == [
        ("192.168.1.1", "Main router", "Confirmed"),
        ("192.168.1.3", "Repeater", "Probable")]
    declared = infrastructure.identify(devices, {}, {}, [], "192.168.1.1", {"192.168.1.4"})
    assert declared[-1]["level"] == "Confirmed (declared by you)"


def test_upnp_access_point_over_real_http(monkeypatch):
    xml = (b"<root><device><deviceType>urn:schemas-upnp-org:device:WLANAccessPointDevice:1"
           b"</deviceType><modelName>Demo AP</modelName></device></root>")

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_GET(self):
            self.send_response(200)
            self.end_headers()
            self.wfile.write(xml)

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    Thread(target=server.serve_forever, daemon=True).start()
    url = f"http://127.0.0.1:{server.server_port}/d.xml"
    assert infrastructure.describe(url, "127.0.0.1") == {}  # out of scope
    monkeypatch.setattr(probe, "is_local", lambda a: True)
    fields = infrastructure.describe(url, "127.0.0.1")
    assert infrastructure.describe(url, "192.168.1.9") == {}  # other host's URL
    server.shutdown()
    found = infrastructure.identify([scan.Device("127.0.0.1")], {"127.0.0.1": fields}, {},
                                    [], None, set())
    assert found[0]["level"] == "Confirmed (self-declared)" and found[0]["model"] == "Demo AP"


def test_channel_analysis():
    make = wireless.AccessPoint
    one = make(False, "a", "n", 1, 2412, 50, "WPA2")
    three = make(False, "b", "n", 3, 2422, 50, "WPA2")
    eleven = make(False, "c", "n", 11, 2462, 50, "WPA2")
    assert wireless.overlaps(one, three) and not wireless.overlaps(one, eleven)
    assert wireless.channel_table([one, three, eleven])[1][-2:] == ["0", "1"]
    text = ("BSS 02:00:00:00:00:01(on w)\n signal: -44.00 dBm\n HT operation:\n"
            "  * secondary channel offset: above\n VHT operation:\n  * channel width: 1\n")
    assert wireless.radio_details(text)["02:00:00:00:00:01"] == {"width": 80, "dbm": -44}


def test_hops():
    hops = wan.parse_hops(" 1:  192.168.1.1  0.4ms\n 2:  100.64.0.1  4ms\n 3:  8.8.8.8  9ms\n")
    assert wan.private_hops(hops) == ["192.168.1.1", "100.64.0.1"]


def test_survey_summary(tmp_path):
    from PIL import Image
    Image.new("RGB", (400, 300)).save(tmp_path / "plan.png")
    item = survey.open_survey("s", tmp_path / "d")
    assert "no measurements" in item.summary()[-1][1]
    item.set_floorplan(tmp_path / "plan.png")
    item.add(10, 10, [{"dbm": -40, "bssid": "a"}, {"dbm": -80, "bssid": "b"}])
    rows = dict(item.summary())
    assert rows["Floor plan"] == "plan.png" and rows["Access points measured"] == "2"
    assert rows["RSSI min / max / average (all readings)"] == "-80 / -40 / -60 dBm"


def test_audit_without_credentials_finds_wired_ap(nvd, monkeypatch, tmp_path):
    def missing(*a, **k):
        raise CommandError("'x' is not installed")

    monkeypatch.setattr(audit.scan, "discover", lambda *a: [
        scan.Device("192.168.1.3", name="hall-repeater"), scan.Device("192.168.1.4")])
    monkeypatch.setattr(audit.announce, "mdns", missing)
    monkeypatch.setattr(audit.announce, "ssdp", lambda own: {})
    monkeypatch.setattr(audit.wireless, "collect", missing)
    monkeypatch.setattr(audit.probe, "fetch_page", missing)
    monkeypatch.setattr(audit.services, "analyse", lambda hosts: [
        Service(h, 22, "open", "SSH", "OpenSSH", "9.6p1") for h in hosts])
    monkeypatch.setattr(audit.store, "DEFAULT", tmp_path / "h.db")
    record = audit.store.record
    monkeypatch.setattr(audit.store, "record", lambda *a: record(*a, tmp_path / "h.db"))
    monkeypatch.setattr(audit.settings, "PATH", tmp_path / "s.json")
    monkeypatch.setattr(survey, "FOLDER", tmp_path / "surveys")
    monkeypatch.setattr(audit.vulnerabilities.load, "__defaults__", (tmp_path / "c.json",))
    update, match = v.update, v.match
    monkeypatch.setattr(audit.vulnerabilities, "update", lambda c: update(c, tmp_path / "c.json"))
    monkeypatch.setattr(audit.vulnerabilities, "match",
                        lambda c, path=tmp_path / "c.json", **k: match(c, path, **k))
    monkeypatch.setattr(audit.Path, "home", lambda: tmp_path)
    info = NetworkInfo(gateways=[Gateway("192.168.1.1", "eth0", None)])
    monkeypatch.setattr(audit.identify, "passive", lambda g: audit.identify.RouterReport())
    monkeypatch.setattr(audit.identify, "active", lambda *a: None)
    path, _, found = audit.run_audit(info, ("192.168.1.0/24", "eth0", "192.168.1.2"),
                                     online=True)
    sections = json.loads(path.with_suffix(".json").read_text())["sections"]
    assert "Repeater" in str(sections["Access points, repeaters and mesh"])
    assert len(sections["CVE applicability and evidence"]) == 2  # one row for two hosts
    lead = next(f for f in found if "192.168.1.4:22" in f.device)
    assert lead.severity == "INFORMATIONAL" and lead.category == "Version match only"
    model = next(r for r in sections["Router identification summary"] if r[0] == "Model")
    assert model[1:3] == ["unavailable", "Unavailable information"]


def test_no_credential_code_remains():
    import importlib.util
    import pathlib

    import routerscope
    assert importlib.util.find_spec("routerscope.router.adapters") is None
    source = "".join(p.read_text() for p in pathlib.Path(routerscope.__file__).parent.rglob("*.py"))
    assert "community string" not in source and "hide_input" not in source
