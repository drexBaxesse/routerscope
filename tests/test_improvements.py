"""2.2.0 changes. Fictional data only."""
from typer.testing import CliRunner

from routerscope.cli import app as cli
from routerscope.devices import scan
from routerscope.discovery import infrastructure
from routerscope.intelligence import vulnerabilities as v
from routerscope.reporting import export
from routerscope.router import oui


def test_privacy_menu_reads_the_section_the_audit_writes(monkeypatch):
    asked = []
    monkeypatch.setattr(cli, "latest_section", asked.append)
    cli.show(8)
    assert asked == ["Privacy assessment"]


def test_router_model_in_web_title_marks_probable_access_point():
    device = scan.Device("192.168.1.25", "02:00:00:00:00:25", ports=[22, 80])
    found = infrastructure.identify([device], {}, {device.ip: [("web page", "Archer C54")]},
                                    [], "192.168.1.1", set())
    assert [(a["role"], a["level"]) for a in found] == [("Access point", "Probable")]


def test_plain_host_is_not_an_access_point():
    device = scan.Device("192.168.1.10", ports=[22, 80])
    texts = {device.ip: [("web page", "My home server")]}
    assert infrastructure.identify([device], {}, texts, [], "192.168.1.1", set()) == []


def test_oui_cache_follows_file_changes(tmp_path):
    database = tmp_path / "oui.txt"
    database.write_text("AA-BB-CC   (hex)\t\tFirst Co\n")
    assert oui.lookup("a8:bb:cc:00:00:01", [database])[0] is None
    assert oui.lookup("ac:bb:cc:00:00:01", [database])[0] is None
    database.write_text("A8-BB-CC   (hex)\t\tSecond Company\n")
    assert oui.lookup("a8:bb:cc:00:00:01", [database])[0] == "Second Company"


def test_fresh_cve_data_is_not_downloaded_again(monkeypatch, tmp_path):
    calls = []

    def fake(url):
        calls.append(url)
        return {"totalResults": 0, "vulnerabilities": []}

    monkeypatch.setattr(v, "_get", fake)
    path = tmp_path / "cache.json"
    v.update("cpe:2.3:a:openbsd:openssh:10.0:p2", path)
    first = len(calls)
    v.update("cpe:2.3:a:openbsd:openssh:6.6.0", path)
    assert first and len(calls) == first


def test_html_report_escapes_network_text(tmp_path):
    export.write(tmp_path / "r.pdf", {"Security findings": [["Severity", "Finding"],
                 ["HIGH", "<script>alert(1)</script>"]]}, "summary")
    text = (tmp_path / "r.html").read_text()
    assert "<script>alert" not in text and 'class="sev"' in text
    assert (tmp_path / "r.html").stat().st_mode & 0o077 == 0


def test_doctor_and_version():
    runner = CliRunner()
    assert "System check" in runner.invoke(cli.app, ["doctor"]).output
    assert "2.7.0" in runner.invoke(cli.app, ["--version"]).output
