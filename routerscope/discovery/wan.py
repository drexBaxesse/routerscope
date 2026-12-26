"""WAN observations that need no router login. Used only with consent."""
import ipaddress
import re
import urllib.request

from routerscope.utils.command import run

SERVICES = {"IPv4": "https://api.ipify.org", "IPv6": "https://api6.ipify.org"}
TARGET = "1.1.1.1"


def external_address(family: str) -> str:
    """Ask the named third-party service which address it sees."""
    with urllib.request.urlopen(SERVICES[family], timeout=8) as response:
        return str(ipaddress.ip_address(response.read(64).decode().strip()))


def parse_hops(text: str) -> list[str]:
    hops = []
    for line in text.splitlines():
        if match := re.match(r"\s*\d+:\s+(\d+\.\d+\.\d+\.\d+)\s", line):
            if match[1] not in hops:
                hops.append(match[1])
    return hops


def first_hops() -> list[str]:
    return parse_hops(run(["tracepath", "-4", "-n", "-m", "4", TARGET], timeout=30))


def private_hops(hops: list[str]) -> list[str]:
    """Leading non-public hops before the first public one."""
    leading = []
    for hop in hops:
        if ipaddress.ip_address(hop).is_global:
            break
        leading.append(hop)
    return leading
