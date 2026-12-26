"""Tests for the 1.1.0 modules. All data is fictional; no external network."""
import socket
import sqlite3
import threading

from typer.testing import CliRunner

from routerscope.cli.app import app
from routerscope.core.models import Service
from routerscope.database import db
from routerscope.devices import classify, scan
from routerscope.discovery import services
from routerscope.intelligence import vulnerabilities as v
from routerscope.security import assess
from routerscope.wifi import scan as wireless


def test_banner_from_real_socket(monkeypatch):
    server = socket.create_server(("127.0.0.1", 0))
    port = server.getsockname()[1]

    def serve():
        for _ in range(2):  # one state check, one banner read
            conn, _ = server.accept()
            with conn:
                try:
                    conn.sendall(b"SSH-2.0-OpenSSH_9.6p1 Debian-1\r\n")
                except OSError:
                    pass

    threading.Thread(target=serve, daemon=True).start()
    monkeypatch.setattr(services, "SPEAKS_FIRST", {port})
    found = services.check("127.0.0.1", port)
    server.close()
    assert (found.state, found.product, found.version) == ("open", "OpenSSH", "9.6p1")
    assert v.banner_cpe(found.product, found.version) == "cpe:2.3:a:openbsd:openssh:9.6:p1"
    assert services.analyse(["127.0.0.1", "8.8.8.8"]) == []  # out of scope


def test_classification_needs_evidence():
    device = scan.Device("192.168.1.9")
    assert classify.classify(device, [], [], None, "192.168.1.2")[:2] == ("unknown", "UNKNOWN")
    assert classify.classify(device, [], ["mDNS x (_ipp._tcp)"], None, "")[0] == "printer"
    assert classify.os_hint("192.168.1.9", []) == "unknown"


def test_exposure_and_wan():
    found = assess.services([Service("192.168.1.1", 80, "open"),
                             Service("192.168.1.5", 445, "filtered")], "192.168.1.1")
    assert [f.title for f in found] == ["Router offers plain HTTP"]
    assert "Carrier-grade" in assess.wan("100.64.1.1")[0].title
    assert assess.wan("8.8.8.8") == [] and assess.wan("junk") == []


def test_wireless():
    text = ("*:02\\:00\\:00\\:00\\:00\\:01:home:6:2437 MHz:80:WEP\n"
            " :02\\:00\\:00\\:00\\:00\\:02:home:8:2447 MHz:40:WPA2\n")
    points = wireless.parse(text)
    assert [p.signal for p in points] == [80, 40]
    assert wireless.groups(points)[1][3] == "SUSPECTED"
    assert wireless.channel_load(points)[1][2] == "1"
    assert len(wireless.findings(points)) == 1


def test_migrates_1_0_database(tmp_path):
    path = tmp_path / "h.db"
    old = sqlite3.connect(path)
    old.executescript(db.MIGRATIONS[0])
    old.execute("INSERT INTO seen VALUES('n','k','ip','a','b')")
    old.commit()
    old.close()
    assert db.save("n", {"service": {"h:22": {"v": 1}}}, path) == []
    assert db.save("n", {"service": {"h:23": {"v": 1}}}, path) == [
        "New service: h:23", "service not observed this time: h:22"]
    check = db.connect(path)
    assert check.execute("SELECT count(*) FROM seen").fetchone()[0] == 1
    assert check.execute("PRAGMA user_version").fetchone()[0] == len(db.MIGRATIONS)
    check.close()


def test_wan_check_refuses(monkeypatch):
    def forbidden(*a):
        raise AssertionError("must not connect")

    monkeypatch.setattr("routerscope.router.probe.port_state", forbidden)
    for args, typed in ((["192.168.1.1"], ""), (["8.8.8.0/24"], ""), (["8.8.8.8"], "no\n")):
        assert CliRunner().invoke(app, ["wan-check", *args], input=typed).exit_code == 0
