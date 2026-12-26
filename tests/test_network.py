"""Tests with fictional fixtures; no network access needed."""
import json

from routerscope.discovery import network
from routerscope.utils.command import CommandError


def test_interfaces():
    text = json.dumps([{
        "ifname": "wlan0", "operstate": "UP", "link_type": "ether",
        "address": "02:00:00:00:00:01",
        "addr_info": [{"family": "inet", "local": "192.0.2.10", "prefixlen": 24}],
    }])
    iface = network.parse_interfaces(text)[0]
    assert iface.ipv4 == ("192.0.2.10/24",)
    assert iface.ipv6 == ()


def test_gateway_order_and_mac():
    routes = network.parse_routes(json.dumps([
        {"dst": "default", "gateway": "192.0.2.254", "dev": "wlan0", "metric": 600},
        {"dst": "default", "gateway": "192.0.2.1", "dev": "eth0", "metric": 100},
    ]), 4)
    macs = network.parse_neighbours(json.dumps([
        {"dst": "192.0.2.1", "dev": "eth0", "lladdr": "02:00:00:00:00:FE",
         "state": ["STALE"]},
    ]))
    first, second = network.find_gateways(routes, macs)
    assert (first.address, first.mac) == ("192.0.2.1", "02:00:00:00:00:fe")
    assert second.mac is None


def test_resolv_conf_ignores_junk():
    text = "# c\nnameserver 192.0.2.1\nnameserver bad\nsearch lan\n"
    assert network.parse_resolv_conf(text) == ["192.0.2.1"]


def test_wifi_escaped_colon():
    links = network.parse_wifi("no:wlan0:1:2412 MHz:Other\n"
                               "yes:wlan0:36:5180 MHz:Cafe\\:5G\n")
    assert [w.ssid for w in links] == ["Cafe:5G"]


def test_missing_tools_are_reported(monkeypatch):
    def fail(args, timeout=10.0):
        raise CommandError("missing")

    monkeypatch.setattr(network, "run", fail)
    info = network.collect()
    assert not info.gateways
    assert any("Interfaces unavailable" in n for n in info.limitations)
