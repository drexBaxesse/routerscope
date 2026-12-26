"""mDNS (via avahi-browse) and SSDP announcements."""
import re
import socket
import time

from routerscope.utils.command import run


def parse_avahi(text: str) -> dict[str, set[str]]:
    found: dict[str, set[str]] = {}
    for line in text.splitlines():
        f = line.split(";")
        if len(f) >= 9 and f[0] == "=" and f[2] == "IPv4":
            found.setdefault(f[7], set()).add(f"mDNS {f[4]} ({f[6]})")
    return found


def mdns() -> dict[str, set[str]]:
    return parse_avahi(run(["avahi-browse", "-atrp"], timeout=20))


def ssdp(own: str, wait: float = 3.0) -> dict[str, set[str]]:
    message = ('M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\n'
               'MAN: "ssdp:discover"\r\nMX: 2\r\nST: ssdp:all\r\n\r\n')
    found: dict[str, set[str]] = {}
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.bind((own, 0))
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(own))
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 2)
        for _ in range(2):  # UDP can be lost
            sock.sendto(message.encode(), ("239.255.255.250", 1900))
        end = time.monotonic() + wait
        while (left := end - time.monotonic()) > 0:
            sock.settimeout(left)
            try:
                data, (host, _) = sock.recvfrom(4096)
            except TimeoutError:
                break
            text = data.decode("utf-8", "replace")
            server = re.search(r"^server:(.*)$", text, re.I | re.M)
            location = re.search(r"^location:\s*(http://\S{1,200})", text, re.I | re.M)
            entry = f"SSDP {server[1].strip()[:80] if server else '(no server name)'}"
            found.setdefault(host, set()).add(
                entry + (f" | {location[1]}" if location else ""))
    return found
