from routerscope.database import db
from routerscope.router import statuspage


def test_html_table():
    page = ("<html><table><tr><td>Model</td><td>F680</td></tr><tr><td>Hardware Version</td>"
            "<td>V6.0</td></tr><tr><td>Software Version</td><td>V6.0.10</td></tr></table></html>")
    assert statuspage.parse(page) == {"router_model": "F680", "router_hardware": "V6.0",
                                      "router_firmware": "V6.0.10"}


def test_copied_text_and_nothing_invented():
    assert statuspage.parse("Firmware Version: 1.2.3\nHardware Version\n")\
        == {"router_firmware": "1.2.3"}
    assert statuspage.parse("<html><body>Login</body></html>") == {}
