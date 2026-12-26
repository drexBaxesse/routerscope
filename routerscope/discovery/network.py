"""Passive local network discovery. Sends no packets."""
import ipaddress
import json
import re
from pathlib import Path

from routerscope.core.models import Gateway, Interface, NetworkInfo, Route, WifiLink
from routerscope.utils.command import CommandError, run


def parse_interfaces(text: str) -> list[Interface]:
    result = []
    for item in json.loads(text):
        addresses = item.get("addr_info", [])

        def cidrs(family: str) -> tuple[str, ...]:
            return tuple(
                f"{a['local']}/{a['prefixlen']}" for a in addresses
                if a.get("family") == family and "local" in a
            )

        mac = item.get("address") if item.get("link_type") == "ether" else None
        result.append(Interface(
            item["ifname"], item.get("operstate", "UNKNOWN"), mac,
            cidrs("inet"), cidrs("inet6"),
        ))
    return result


def parse_routes(text: str, family: int) -> list[Route]:
    return [
        Route(r["dst"], hop.get("gateway"), hop["dev"], r.get("metric", 0), family)
        for r in json.loads(text) for hop in r.get("nexthops", [r]) if "dev" in hop
    ]


def parse_neighbours(text: str) -> dict[tuple[str, str], str]:
    """Map (address, interface) to MAC, ignoring failed entries."""
    return {
        (n["dst"], n["dev"]): n["lladdr"].lower()
        for n in json.loads(text)
        if "lladdr" in n and "dev" in n and "FAILED" not in n.get("state", [])
    }


def find_gateways(routes: list[Route], neighbours: dict) -> list[Gateway]:
    """Gateways of all default routes, IPv4 first, lowest metric first."""
    found: dict[tuple[str, str], Gateway] = {}
    for route in sorted(routes, key=lambda r: (r.family, r.metric)):
        if route.destination == "default" and route.gateway:
            key = (route.gateway, route.interface)
            found.setdefault(key, Gateway(*key, neighbours.get(key)))
    return list(found.values())


def parse_resolv_conf(text: str) -> list[str]:
    servers = []
    for line in text.splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[0] == "nameserver":
            try:
                ipaddress.ip_address(parts[1].split("%")[0])
            except ValueError:
                continue
            servers.append(parts[1])
    return servers


def parse_wifi(text: str) -> list[WifiLink]:
    """Parse terse nmcli output: ACTIVE,DEVICE,CHAN,FREQ,SSID."""
    links = []
    for line in text.splitlines():
        fields = [
            re.sub(r"\\(.)", r"\1", f) for f in re.split(r"(?<!\\):", line, maxsplit=4)
        ]
        if len(fields) == 5 and fields[0] == "yes":
            _, device, channel, frequency, ssid = fields
            links.append(WifiLink(device, ssid, channel, frequency))
    return links


def read_dns(info: NetworkInfo) -> None:
    try:
        servers = parse_resolv_conf(Path("/etc/resolv.conf").read_text())
        upstream = Path("/run/systemd/resolve/resolv.conf")
        if servers == ["127.0.0.53"] and upstream.exists():
            servers = parse_resolv_conf(upstream.read_text())
            info.limitations.append(
                "DNS: systemd-resolved stub in use; showing its upstream servers."
            )
        info.dns_servers = servers
    except OSError as exc:
        info.limitations.append(f"DNS servers unavailable: {exc}")


def collect() -> NetworkInfo:
    """Collect what the local system knows. Each failure is reported."""
    info = NetworkInfo()
    errors = (CommandError, ValueError, KeyError)

    try:
        info.interfaces = parse_interfaces(run(["ip", "-j", "address", "show"]))
    except errors as exc:
        info.limitations.append(f"Interfaces unavailable: {exc}")

    for family in (4, 6):
        try:
            text = run(["ip", "-j", f"-{family}", "route", "show"])
            info.routes += parse_routes(text, family)
        except errors as exc:
            info.limitations.append(f"IPv{family} routes unavailable: {exc}")

    neighbours: dict = {}
    try:
        neighbours = parse_neighbours(run(["ip", "-j", "neigh", "show"]))
    except errors as exc:
        info.limitations.append(f"Neighbour table unavailable: {exc}")

    info.gateways = find_gateways(info.routes, neighbours)
    if not info.gateways:
        info.limitations.append(
            "No default gateway found (disconnected, or a VPN routes without one)."
        )
    read_dns(info)

    try:
        info.wifi = parse_wifi(run([
            "nmcli", "-t", "-f", "ACTIVE,DEVICE,CHAN,FREQ,SSID",
            "device", "wifi", "list", "--rescan", "no",
        ]))
    except CommandError as exc:
        info.limitations.append(f"Wi-Fi details unavailable: {exc}")
    return info
