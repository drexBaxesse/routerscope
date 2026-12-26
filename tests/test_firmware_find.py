from routerscope.router import hardware, probe


def test_unlabelled_zte_release_in_frame_and_script(monkeypatch):
    for extra in ('<frame src="a.html">', '<script src="a.js"></script>'):
        pages = {"http://192.168.1.1/": "<title>F680</title>" + extra}
        monkeypatch.setattr(probe, "_open", lambda url, p=pages: (
            200, {}, p.get(url, 'var v="V6.0.10P3N9";')))
        details = dict(probe.fetch_page("http://192.168.1.1/").details)
        assert details[hardware.FIRMWARE] == "V6.0.10P3N9"


def test_library_version_is_not_firmware():
    assert hardware.FIRMWARE not in dict(hardware.from_page("jQuery v1.12.4"))
