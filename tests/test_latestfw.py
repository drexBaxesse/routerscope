from routerscope.intelligence import latestfw


def test_parses_version_from_vendor_page(monkeypatch):
    monkeypatch.setattr(latestfw, "_get", lambda url: "Latest Firmware Version: V1.2.3 Build 4")
    assert latestfw.latest_published("TP-Link", "Archer C54") == ("V1.2.3", "tplink")


def test_unknown_vendor_returns_none():
    assert latestfw.latest_published("ZTE", "F680") is None


def test_page_without_a_version_returns_none(monkeypatch):
    monkeypatch.setattr(latestfw, "_get", lambda url: "<html>no data</html>")
    assert latestfw.latest_published("TP-Link", "Archer C54") is None


def test_network_failure_returns_none(monkeypatch):
    def boom(url):
        raise OSError("no route")
    monkeypatch.setattr(latestfw, "_get", boom)
    assert latestfw.latest_published("TP-Link", "Archer C54") is None
