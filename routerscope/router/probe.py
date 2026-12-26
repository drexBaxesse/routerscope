"""Bounded, unauthenticated checks against ONE local gateway address."""
import html
import http.client
import ipaddress
import re
import socket
import ssl
import time
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from urllib.parse import urlsplit

from routerscope.router import hardware

PORTS = {21: "FTP", 22: "SSH", 23: "Telnet", 53: "DNS", 80: "HTTP",
         443: "HTTPS", 8080: "HTTP alt", 8443: "HTTPS alt"}
LIMIT = 65536
LOCAL = ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16")


@dataclass(frozen=True)
class Page:
    url: str
    status: int
    server: str
    title: str
    auth: str
    details: tuple[tuple[str, str], ...] = ()  # hardware/firmware it states


def is_local(address: str) -> bool:
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return False
    return ip.version == 4 and any(ip in ipaddress.ip_network(n) for n in LOCAL)


def open_ports(host: str, ports=PORTS, timeout: float = 1.5) -> list[int]:
    found = []
    for port in ports:
        try:
            with socket.create_connection((host, port), timeout):
                found.append(port)
        except OSError:
            pass
    return found


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


def _open(url: str, timeout: float = 4.0):
    """GET without proxies or automatic redirects; return (status, headers, body)."""
    # Routers use self-signed certificates, so identity is NOT verified.
    context = ssl._create_unverified_context()
    # Older firmware lacks RFC 5746. The TLS module still reports that as a finding.
    context.options |= getattr(ssl, "OP_LEGACY_SERVER_CONNECT", 0x4)
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({}),
        urllib.request.HTTPSHandler(context=context), _NoRedirect())
    try:
        response = opener.open(url, timeout=timeout)
    except urllib.error.HTTPError as error:
        response = error
    with response:
        body, end = b"", time.monotonic() + 8  # total deadline against slow servers
        while len(body) < LIMIT and time.monotonic() < end:
            if not (chunk := response.read1(LIMIT - len(body))):
                break
            body += chunk
        return response.code, response.headers, body.decode("utf-8", "replace")


# Only static files are followed: a link found in a page must never trigger an action.
UNSAFE = re.compile(r"reboot|restart|reset|restore|logout|upgrade|apply|delete|save", re.I)
CLIENT_REDIRECT = re.compile(
    r"""(?:http-equiv=["']?refresh[^>]*?url=|location(?:\.href)?\s*=\s*|"""
    r"""location\.(?:replace|assign)\(\s*)["']?([\w./:-]+)""", re.I)
SCRIPT = re.compile(r"""<script[^>]+src\s*=\s*["']([^"']+)["']""", re.I)
FRAME = re.compile(r"""<i?frame[^>]+src\s*=\s*["']([^"']+)["']""", re.I)
LIBRARY = re.compile(r"jquery|bootstrap|angular|react|vue|crypto|aes|rsa|md5|sha\d", re.I)


def static_target(base: str, link: str, suffixes: tuple[str, ...]) -> str:
    """Resolve a link; return "" unless it is a harmless file on the same device."""
    url = urllib.parse.urljoin(base, link.split("?")[0].split("#")[0])
    parts, origin = urlsplit(url), urlsplit(base)
    same = (parts.scheme, parts.netloc) == (origin.scheme, origin.netloc)
    upgrade = parts.scheme == "https" and parts.netloc == origin.hostname  # to port 443
    if not (same or upgrade) \
            or UNSAFE.search(parts.path) or not parts.path.lower().endswith(suffixes):
        return ""
    return url


def fetch_page(url: str) -> Page:
    """Fetch a page, following at most two redirects on the same host."""
    host = urlsplit(url).hostname
    for _ in range(3):
        status, headers, body = _open(url)
        target = urllib.parse.urljoin(url, headers.get("Location", ""))
        if status in (301, 302, 303, 307, 308) and target != url \
                and urlsplit(target).hostname == host \
                and urlsplit(target).scheme in ("http", "https"):
            url = target
            continue
        break
    details: dict[str, str] = {}
    title = ""
    for hop in range(3):  # many routers serve a stub that redirects in the browser
        found = re.search(r"<title[^>]*>(.*?)</title>", body, re.I | re.S)
        if found:
            title = " ".join(html.unescape(found[1]).split())[:120] or title
        if status != 200:
            break
        for name, value in hardware.from_page(body):
            details.setdefault(name, value)
        link = CLIENT_REDIRECT.search(body) if len(body) < 4000 and hop < 2 else None
        target = static_target(url, link[1], ("/", ".htm", ".html", ".asp", ".php")) \
            if link else ""
        if not target or target == url:
            break
        try:
            next_status, next_headers, next_body = _open(target)
        except (OSError, ValueError, http.client.HTTPException):
            break
        url, status, headers, body = target, next_status, next_headers, next_body
    if status == 200:  # versions are often kept in the login page's own scripts
        scripts = [t for src in SCRIPT.findall(body) if not LIBRARY.search(src)
                   and (t := static_target(url, src, (".js",)))]
        frames = [t for src in FRAME.findall(body)
                  if (t := static_target(url, src, (".htm", ".html", ".asp")))]
        for script in list(dict.fromkeys(frames))[:4] + list(dict.fromkeys(scripts))[:6]:
            try:
                code_status, _, code = _open(script)
            except (OSError, ValueError, http.client.HTTPException):
                continue
            if code_status == 200:
                for name, value in hardware.from_page(code):
                    if name != hardware.PLATFORM:
                        details.setdefault(name, value)
    return Page(url, status, headers.get("Server", ""), title,
                headers.get("WWW-Authenticate", ""), tuple(details.items()))


def parse_description(text: str) -> dict[str, str]:
    """Read identity fields from a UPnP device description."""
    if "<!DOCTYPE" in text.upper():
        raise ValueError("DOCTYPE not accepted")
    wanted = {"manufacturer", "modelName", "modelNumber", "modelDescription",
              "friendlyName", "hardwareVersion", "firmwareVersion", "softwareVersion"}
    found: dict[str, str] = {}
    for element in ET.fromstring(text).iter():
        name = element.tag.rsplit("}", 1)[-1]
        if name in wanted and element.text and element.text.strip():
            found.setdefault(name, element.text.strip()[:120])
    return found


def upnp_identity(host: str, timeout: float = 3.0) -> tuple[dict[str, str], str]:
    """Ask the gateway by unicast SSDP, then read its description. No changes."""
    request = (f"M-SEARCH * HTTP/1.1\r\nHOST: {host}:1900\r\n"
               'MAN: "ssdp:discover"\r\nMX: 1\r\nST: upnp:rootdevice\r\n\r\n')
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(timeout)
        sock.connect((host, 1900))  # only accept replies from the gateway
        sock.send(request.encode())
        reply = sock.recv(4096).decode("utf-8", "replace")
    match = re.search(r"^location:\s*(\S+)", reply, re.I | re.M)
    if not match or urlsplit(match[1]).hostname != host \
            or urlsplit(match[1]).scheme != "http":
        raise ValueError("reply had no usable description URL on the gateway")
    status, _, body = _open(match[1])
    if status != 200:
        raise ValueError(f"description returned HTTP {status}")
    return parse_description(body), match[1]


def port_state(host: str, port: int, timeout: float = 1.5) -> str:
    try:
        with socket.create_connection((host, port), timeout):
            return "open"
    except ConnectionRefusedError:
        return "closed"
    except TimeoutError:
        return "filtered"
    except OSError:
        return "unreachable"


IGD_ACTIONS = {"GetExternalIPAddress": {"NewExternalIPAddress": "WAN address"},
               "GetStatusInfo": {"NewConnectionStatus": "WAN connection status",
                                 "NewUptime": "WAN connection uptime (seconds)"}}


def igd(description_url: str) -> dict[str, str]:
    """Read-only UPnP IGD queries that the router answers without a login."""
    status, _, text = _open(description_url)
    if status != 200 or "<!DOCTYPE" in text.upper():
        return {}
    for service in ET.fromstring(text).iter():
        fields = {c.tag.rsplit("}", 1)[-1]: (c.text or "").strip() for c in service}
        kind = fields.get("serviceType", "")
        if "WANIPConnection" not in kind and "WANPPPConnection" not in kind:
            continue
        url = urllib.parse.urljoin(description_url, fields.get("controlURL", ""))
        if urlsplit(url).netloc != urlsplit(description_url).netloc:
            return {}
        found: dict[str, str] = {}
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect())
        for action, wanted in IGD_ACTIONS.items():
            body = ('<?xml version="1.0"?><s:Envelope '
                    'xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body>'
                    f'<u:{action} xmlns:u="{kind}"/></s:Body></s:Envelope>')
            request = urllib.request.Request(url, body.encode(), {
                "Content-Type": "text/xml", "SOAPAction": f'"{kind}#{action}"'})
            try:
                with opener.open(request, timeout=4) as response:
                    reply = response.read(LIMIT).decode("utf-8", "replace")
            except OSError:
                continue
            for tag, label in wanted.items():
                if match := re.search(rf"<{tag}>([^<]{{1,64}})<", reply):
                    found[label] = match[1]
        return found
    return {}
