"""Router identification tests: fictional data and a loopback server."""
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from routerscope.cli import app as cli
from routerscope.core.models import Gateway
from routerscope.router import identify, oui, probe


def test_oui(tmp_path):
    db = tmp_path / "oui.txt"
    db.write_text("00-00-5E   (hex)\t\tExample Vendor\n")
    assert oui.lookup("00:00:5e:00:00:01", [db])[0] == "Example Vendor"
    assert oui.lookup("02:00:00:00:00:01", [db])[0] is None
    assert oui.lookup("00:11:22:00:00:01", [db])[0] is None


def test_line_breaks_survive_but_control_codes_do_not():
    assert cli.safe("fd00::1/128\nfe80::1/64\x1b") == "fd00::1/128\nfe80::1/64"


def test_public_address_is_never_probed(monkeypatch):
    monkeypatch.setattr(probe, "open_ports", lambda *a: pytest.fail("probed"))
    report = identify.RouterReport()
    identify.active(Gateway("8.8.8.8", "eth0", None), report)
    assert "not probed" in report.limitations[0]


def test_dhcp_and_description():
    text = "DHCP4.OPTION[1]:dhcp_server_identifier = 192.0.2.1\n"
    assert identify.parse_dhcp(text) == {"dhcp_server_identifier": "192.0.2.1"}
    xml = '<root xmlns="urn:x"><device><modelName>Demo 1</modelName></device></root>'
    assert probe.parse_description(xml) == {"modelName": "Demo 1"}
    with pytest.raises(ValueError):
        probe.parse_description("<!DOCTYPE x><root/>")


def test_web_page_redirect_and_auth():
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path == "/":
                self.send_response(302)
                self.send_header("Location", "/login")
                self.end_headers()
                return
            self.send_response(401)
            self.send_header("WWW-Authenticate", 'Basic realm="Demo"')
            self.end_headers()
            self.wfile.write(b"<title>Sign in</title>")

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        port = server.server_port
        page = probe.fetch_page(f"http://127.0.0.1:{port}/")
        assert (page.status, page.title) == (401, "Sign in")
        assert "Demo" in page.auth
        assert probe.open_ports("127.0.0.1", [port]) == [port]
    finally:
        server.shutdown()
