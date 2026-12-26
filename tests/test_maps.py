import pytest
from PIL import Image

from routerscope.devices.scan import Device
from routerscope.topology import graph
from routerscope.wifi import survey


def test_topology(tmp_path):
    nodes, links = graph.build([Device("192.168.1.2"), Device("192.168.1.9", name="</script>")],
                               "192.168.1.1", "192.168.1.2")
    assert sorted(x["confidence"] for x in links) == ["CONFIRMED", "INFERRED", "INFERRED"]
    page = graph.write(tmp_path / "t", nodes, links).read_text()
    assert page.count("</script>") == 1
    assert graph.drawing(nodes, links).width > 0


def test_heatmap_leaves_unmeasured_blank(tmp_path):
    Image.new("RGB", (400, 300), "white").save(tmp_path / "plan.png")
    survey.add(tmp_path / "s.csv", 50, 50, dbm=-80)
    note = survey.render(tmp_path / "s.csv", tmp_path / "plan.png", tmp_path / "h.png")
    assert "1 weak" in note
    image = Image.open(tmp_path / "h.png").convert("RGB")
    assert image.getpixel((350, 250)) == (255, 255, 255)
    assert image.getpixel((50, 30)) != (255, 255, 255)


def test_iw_parser():
    text = "Connected to 02:00:00:00:00:01 (on wlan0)\n SSID: demo\n freq: 5180\n signal: -51 dBm\n"
    assert survey.parse_link(text)["dbm"] == -51
    with pytest.raises(ValueError):
        survey.parse_link("Not connected.")
