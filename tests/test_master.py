"""Master audit and survey workflow. Fictional data; no wireless hardware used."""
import json
import threading
import urllib.error
import urllib.request

import pytest
from PIL import Image
from typer.testing import CliRunner

from routerscope.cli.app import app
from routerscope.core import audit
from routerscope.core.models import NetworkInfo, Service
from routerscope.core.results import Session, Skipped
from routerscope.devices import scan
from routerscope.utils.command import CommandError
from routerscope.wifi import survey, web

SCAN = """BSS 02:00:00:00:00:01(on wlan0) -- associated
\tfreq: 5180
\tsignal: -48.00 dBm
\tlast seen: 120 ms ago
\tSSID: home
BSS 02:00:00:00:00:02(on wlan0)
\tfreq: 2437.0
\tsignal: -77.00 dBm
\tlast seen: 90000 ms ago
\tSSID: stale
"""


@pytest.fixture
def folder(monkeypatch, tmp_path):
    monkeypatch.setattr(survey, "FOLDER", tmp_path / "surveys")
    Image.new("RGB", (400, 300), "white").save(tmp_path / "plan.jpg")
    return tmp_path


def make(tmp_path, name="home", point=True):
    item = survey.open_survey(name)
    item.set_floorplan(tmp_path / "plan.jpg")
    if point:
        item.add(50, 50, [{"dbm": -55, "bssid": "02:00:00:00:00:01", "ssid": "home"}])
    return item


def test_floorplan_validation(folder):
    item = survey.open_survey("new")
    (folder / "bad.png").write_text("not an image")
    (folder / "plan.gif").write_bytes(b"GIF89a")
    for path in ("idk", folder, folder / "bad.png", folder / "plan.gif"):
        with pytest.raises(survey.SurveyError):
            item.set_floorplan(path)
    assert not item.floorplan
    Image.new("RGB", (10, 10)).save(folder / "p.webp")
    item.set_floorplan(folder / "p.webp")
    assert item.size() == (10, 10)
    with pytest.raises(survey.SurveyError):
        survey.open_survey("../x")


def test_reported_failure_is_fixed(folder):
    """'whoami' does not exist and 'idk' is not an image: explain, then cancel."""
    result = CliRunner().invoke(app, ["wifi-survey"], input="whoami\ny\nidk\n\n")
    assert result.exit_code == 0 and result.exception is None
    assert "No file at 'idk'" in result.output and "Cancelled" in result.output
    empty = CliRunner().invoke(app, ["wifi-map", "whoami"])
    assert empty.exit_code == 0 and "no measurements" in empty.output


def test_new_then_existing_survey(folder):
    path = folder / "plan.jpg"
    first = CliRunner().invoke(app, ["wifi-survey"],
                               input=f"home\ny\n{path}\n2\n10,10\n-60\n\n3\n0\n")
    assert first.exit_code == 0 and "Heatmap:" in first.output
    item = survey.open_survey("home")
    assert [r["dbm"] for r in item.rows()] == ["-60"]
    again = CliRunner().invoke(app, ["wifi-survey"], input="home\n0\n")
    assert again.exit_code == 0 and "Create it" not in again.output
    with pytest.raises(survey.SurveyError):
        item.add(999, 1, [{"dbm": -50, "bssid": "m"}])
    assert item.undo() and not item.rows()


def test_scan_parsing_and_capture(monkeypatch):
    assert [(r["dbm"], r["channel"]) for r in survey.parse_scan(SCAN)] == [(-48, "36")]

    def fake(args, timeout=10):
        if args[:2] == ["iw", "dev"] and len(args) == 2:
            return "phy#0\n\tInterface wlan0\n\t\ttype managed\n"
        if args[-1] == "dump":
            return SCAN
        if args[-1] == "link":
            return "Connected to 02:00:00:00:00:01\n SSID: home\n freq: 5180\n signal: -51 dBm\n"
        return ""

    monkeypatch.setattr(survey, "run", fake)
    assert [r["dbm"] for r in survey.capture(wait=0)] == [-51]


def test_no_wireless_hardware(monkeypatch):
    monkeypatch.setattr(survey, "run", lambda *a, **k: "")
    with pytest.raises(survey.SurveyError, match="Ethernet"):
        survey.capture(wait=0)

    def missing(*a, **k):
        raise CommandError("'iw' is not installed")

    monkeypatch.setattr(survey, "run", missing)
    with pytest.raises(survey.SurveyError, match="Install 'iw'"):
        survey.capture(wait=0)


def test_interpolation():
    points = [(0, 0, -40), (100, 0, -80)]
    assert survey.interpolate(points, 50, 0, 60) == -60
    assert survey.interpolate(points, 10, 0, 60, method="nearest") == -40
    assert survey.interpolate(points, 500, 500, 60) is None


def test_local_measurement_page(folder):
    server, url = web.create_server(make(folder, point=False))
    worker = threading.Thread(target=web.serve, args=(server,), daemon=True)
    worker.start()

    def post(route, body):
        request = urllib.request.Request(url + route, json.dumps(body).encode())
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        with opener.open(request, timeout=5) as response:
            return json.load(response)

    assert post("point", {"x": 5, "y": 6, "dbm": "-70"})["points"] == [[5, 6]]
    assert "Not saved" in post("point", {"x": 5, "y": 6, "dbm": "20"})["message"]
    with pytest.raises(urllib.error.HTTPError):
        urllib.request.build_opener(urllib.request.ProxyHandler({})).open(
            url.rsplit("/", 2)[0] + "/wrong/", timeout=5)
    post("finish", {})
    worker.join(5)
    assert not worker.is_alive()


def test_module_isolation():
    session = Session()

    def boom(m):
        raise RuntimeError("boom")

    def skip(m):
        raise Skipped("not asked")

    session.run("a", "x", boom)
    session.run("b", "x", skip)
    session.run("c", "x", lambda m: m.errors.append("one source failed"))
    assert [m.status for m in session.modules] == ["failed", "skipped", "partial"]
    assert all(m.started and m.finished for m in session.modules)


@pytest.mark.parametrize("broken", [False, True])
def test_master_report(monkeypatch, folder, broken):
    def missing(*a, **k):
        raise CommandError("'x' is not installed")

    def crash(*a, **k):
        raise RuntimeError("scanner crashed")

    calls = []
    monkeypatch.setattr(audit.scan, "discover",
                        lambda *a: calls.append(a) or [scan.Device("192.168.1.9")])
    monkeypatch.setattr(audit.announce, "mdns", missing)
    monkeypatch.setattr(audit.announce, "ssdp", lambda own: {})
    monkeypatch.setattr(audit.wireless, "collect", missing)
    monkeypatch.setattr(audit.services, "analyse", crash if broken else
                        lambda hosts: [Service("192.168.1.9", 23, "open", "Telnet")])
    monkeypatch.setattr(audit.store, "DEFAULT", folder / "h.db")
    record = audit.store.record
    monkeypatch.setattr(audit.store, "record", lambda *a: record(*a, folder / "h.db"))
    monkeypatch.setattr(audit.settings, "PATH", folder / "s.json")
    monkeypatch.setattr(audit.Path, "home", lambda: folder)
    make(folder)
    path, summary, _ = audit.run_audit(NetworkInfo(), ("192.168.1.0/24", "eth0", "192.168.1.2"))
    sections = json.loads(path.with_suffix(".json").read_text())["sections"]
    status = dict(sections["Module status"][1:])
    assert len(calls) == 1 and status["History"] == "completed"
    assert status["Wireless discovery"].startswith("unavailable")
    assert status["TCP services"].startswith("failed" if broken else "completed")
    assert status["Wi-Fi heatmap"] == "completed"
    assert "Not fully collected" in summary
    pdf = path.read_bytes()
    assert pdf.startswith(b"%PDF") and b"/Outlines" in pdf
    assert b"/Subtype /Image" in pdf and list(path.parent.glob("audit-*-home-*.png"))
