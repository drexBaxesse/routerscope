import pytest

from routerscope.router import fingerprint, probe


def test_every_definition_loads():
    assert len(fingerprint.load()) >= 5


def test_detect_reads_netgear_and_ignores_404(monkeypatch):
    def fake(url):
        if url.endswith("/currentsetting.htm"):
            return 200, {}, "Firmware=V1.0.2\r\nModel=R7000\r\n"
        return 404, {}, "Model Name: WRONG GetDeviceSettings"

    monkeypatch.setattr(probe, "_open", fake)
    found = {(n, v) for n, v, _ in fingerprint.detect("http://192.168.1.1:80")}
    assert found == {("Model", "R7000"), ("Firmware version", "V1.0.2")}


@pytest.mark.parametrize("path", ["/reboot.cgi", "//evil.example/x", "/a?do=1"])
def test_unsafe_paths_rejected(path):
    with pytest.raises(ValueError):
        fingerprint.check({"name": "x", "path": path, "require": "x", "fields": {}})


def test_broken_redirect_keeps_first_page(monkeypatch):
    def fake(url):
        if url.endswith("next.htm"):
            raise ValueError("bad reply")
        return 200, {}, '<title>R1</title><script>location.href="next.htm"</script>'

    monkeypatch.setattr(probe, "_open", fake)
    assert probe.fetch_page("http://192.168.1.1/").title == "R1"
