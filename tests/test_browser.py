from routerscope.router import browser


class Frame:
    def __init__(self, text):
        self.text = text

    def inner_text(self, selector, timeout):
        return self.text


class Page:
    frames = [Frame("Menu"), Frame("Modèle\tF680\nVersion matérielle\tV6.0\nVersion logicielle\tV6.0.10P3N9")]


def test_reads_versions_from_frames_in_french():
    assert browser.read_page(Page()) == {"router_model": "F680", "router_hardware": "V6.0",
                                         "router_firmware": "V6.0.10P3N9"}
