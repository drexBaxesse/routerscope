from routerscope.core import settings
from routerscope.discovery import identity
from routerscope.router import hardware, identify, probe


def test_labelled_values_from_html_and_script():
    page = ("<table><tr><td>Hardware Version:</td><td>V9.1</td></tr></table>"
            '<script>var softwareVersion = "V9.0.11P1N1";</script>')
    found = dict(hardware.from_page(page))
    assert found[hardware.HARDWARE] == "V9.1"
    assert found[hardware.FIRMWARE] == "V9.0.11P1N1"


def test_unlabelled_numbers_are_ignored():
    page = '<script src="jquery-3.6.0.js"></script><p>Version 2.4 GHz, update your firmware</p>'
    assert hardware.from_page(page) == ()


def test_platform_and_components():
    assert dict(hardware.from_page("<title>LuCI</title>"))[hardware.PLATFORM] == "OpenWrt"
    assert hardware.components("SSH-2.0-dropbear_2019.78") == ["dropbear 2019.78"]


def test_fetch_page_keeps_details_only_on_success(monkeypatch):
    for status, expected in ((200, 1), (401, 0)):
        monkeypatch.setattr(probe, "_open", lambda url: (status, {}, "Firmware Version: 1.2.3"))
        assert len(probe.fetch_page("http://192.168.1.1/").details) == expected


def test_recognition_reports_conflicts_and_gaps():
    report = identify.RouterReport()
    report.facts.append(identify.Fact(hardware.FIRMWARE, "1.0", "declared by you",
                                      "HIGH CONFIDENCE"))
    report.pages = [probe.Page("http://192.168.1.1/", 200, "", "", "",
                               ((hardware.FIRMWARE, "2.0"),))]
    identify.add_recognition("192.168.1.1", report)
    notes = " ".join(report.limitations)
    assert "disagree" in notes and "router_hardware" in notes


def test_declared_settings_become_facts(tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "PATH", tmp_path / "settings.json")
    settings.save("router_firmware", "3.1.4")
    report = identify.RouterReport()
    identify.add_declared(report)
    assert [(f.value, f.source) for f in report.facts] == [("3.1.4", "declared by you")]


def test_identity_uses_stated_and_upnp_firmware():
    class Device:
        vendor = ""

    rows = identity.attributes(Device(), {"firmwareVersion": "4.5"}, [], "", None,
                               [("Hardware revision", "A1", "Declared by you", "you")])
    values = {r[0]: r[1] for r in rows}
    assert values["Firmware"] == "4.5" and values["Hardware revision"] == "A1"


def test_follows_stub_redirect_and_reads_scripts_safely(monkeypatch):
    site = {
        "/": '<script>window.location.href="/login.html";</script>',
        "/login.html": '<title>Login</title><script src="js/info.js?v=2"></script>'
                       '<script src="/reboot.js"></script>'
                       '<script src="http://example.com/x.js"></script>',
        "/js/info.js": 'var modelName="Archer C6"; var firmwareVersion="1.3.0";'
                       'var hardwareVersion="V2";',
    }
    asked = []

    def fake(url):
        path = probe.urlsplit(url).path
        asked.append(path)
        return 200, {}, site[path]

    monkeypatch.setattr(probe, "_open", fake)
    page = probe.fetch_page("http://192.168.1.1/")
    assert dict(page.details) == {"Model": "Archer C6", "Firmware version": "1.3.0",
                                  "Hardware revision": "V2"}
    assert asked == ["/", "/login.html", "/js/info.js"]


def test_action_links_are_never_followed():
    base = "http://192.168.1.1/"
    for link in ("/reboot.html", "/cgi-bin/factory", "http://8.8.8.8/a.html"):
        assert probe.static_target(base, link, (".html",)) == ""


def test_saved_values_stay_with_their_router(tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "PATH", tmp_path / "settings.json")
    settings.save("router_model", "X1")
    settings.save("router_mac", "aa:bb:cc:dd:ee:ff")
    report = identify.RouterReport()
    identify.add_declared(report, "11:22:33:44:55:66")
    assert report.facts == []


def test_redirect_may_upgrade_to_https_on_the_same_device_only():
    base = "http://192.168.1.25:80/"
    assert probe.static_target(base, "https://192.168.1.25/", ("/",))
    assert not probe.static_target(base, "https://192.168.1.26/", ("/",))
    assert not probe.static_target("https://192.168.1.25/", "http://192.168.1.25/", ("/",))


def test_page_reader_accepts_legacy_renegotiation(monkeypatch):
    contexts = []

    def capture(context):
        contexts.append(context)
        raise RuntimeError("stop before connecting")

    monkeypatch.setattr(probe.urllib.request, "HTTPSHandler", capture)
    try:
        probe._open("https://192.168.1.25/")
    except RuntimeError:
        pass
    assert contexts[0].options & getattr(probe.ssl, "OP_LEGACY_SERVER_CONNECT", 0x4)
