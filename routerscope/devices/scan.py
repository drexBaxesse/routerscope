"""Device discovery on one confirmed private subnet."""
import ipaddress
import socket
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field

from routerscope.discovery.network import parse_neighbours
from routerscope.router import oui, probe
from routerscope.utils.command import CommandError, run


@dataclass
class Device:
    ip: str
    mac: str = ""
    vendor: str = ""
    name: str = ""
    method: str = ""
    ipv6: list[str] = field(default_factory=list)
    ports: list[int] = field(default_factory=list)


def candidates(info) -> list[tuple[str, str, str]]:
    """(subnet, interface, own address) for scannable directly attached networks."""
    found = []
    for iface in info.interfaces:
        for cidr in iface.ipv4:
            own = ipaddress.ip_interface(cidr)
            if probe.is_local(str(own.ip)) and 24 <= own.network.prefixlen <= 30:
                if not any(f[:2] == (str(own.network), iface.name) for f in found):
                    found.append((str(own.network), iface.name, str(own.ip)))
    return found


def _ping(host: str) -> bool:
    try:
        run(["ping", "-n", "-c", "1", "-W", "1", host], timeout=3)
        return True
    except CommandError:
        return False


def _name(host: str) -> str:
    try:
        return socket.gethostbyaddr(host)[0]
    except OSError:
        return ""


def discover(subnet: str, interface: str, own: str, limits: list[str],
             ports: bool = True) -> list[Device]:
    hosts = [str(h) for h in ipaddress.ip_network(subnet).hosts()]
    if len(hosts) > 254 or not all(map(probe.is_local, hosts)):
        raise ValueError("only private subnets of /24 or smaller may be scanned")
    with ThreadPoolExecutor(32) as pool:
        replied = {h for h, ok in zip(hosts, pool.map(_ping, hosts)) if ok}
    try:  # one link-local multicast ping fills the IPv6 neighbour table
        run(["ping", "-6", "-n", "-c", "2", "-W", "1", f"ff02::1%{interface}"], timeout=5)
    except CommandError as exc:
        limits.append(f"IPv6 multicast ping got no result: {exc}")
    try:
        table = {k: v for k, v in parse_neighbours(run(["ip", "-j", "neigh", "show"])).items()
                 if k[1] == interface}
    except (CommandError, ValueError) as exc:
        limits.append(f"Neighbour table unavailable: {exc}")
        table = {}
    macs = {ip: mac for (ip, _), mac in table.items()}
    devices = []
    present = sorted((replied | set(macs) | {own}) & set(hosts), key=ipaddress.ip_address)
    with ThreadPoolExecutor(16) as pool:  # a silent resolver can take seconds per address
        names = dict(zip(present, pool.map(_name, present)))
    for ip in present:
        mac = macs.get(ip, "")
        method = "this computer" if ip == own else \
            "ping reply" if ip in replied else "neighbour cache (may be stale)"
        devices.append(Device(
            ip, mac, (oui.lookup(mac)[0] or "") if mac else "", names[ip], method,
            [a for a, m in macs.items() if mac and m == mac and ":" in a]))
    # IPv6-only neighbours (no IPv4 address shares their MAC)
    seen = {d.mac for d in devices if d.mac}
    for (address, _), mac in sorted(table.items()):
        if ":" in address and mac not in seen:
            seen.add(mac)
            devices.append(Device(
                address, mac, oui.lookup(mac)[0] or "", "", "IPv6 neighbour cache",
                [a for a, m in macs.items() if m == mac and ":" in a]))
    with ThreadPoolExecutor(8) as pool:
        if ports:
            for device, found in zip(devices, pool.map(lambda d: probe.open_ports(d.ip), devices)):
                device.ports = found
    limits.append("Sleeping, firewalled or isolated devices may be missing.")
    return devices
