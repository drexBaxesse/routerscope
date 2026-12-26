"""Privacy findings from observed configuration."""
import ipaddress

from routerscope.security.tls import Finding
from routerscope.utils.command import run


def wifi_security() -> str | None:
    for line in run(["nmcli", "-t", "-f", "ACTIVE,SECURITY", "device", "wifi",
                     "list", "--rescan", "no"]).splitlines():
        active, _, security = line.partition(":")
        if active == "yes":
            return security
    return None


def assess(dns: list[str], security: str | None, ports: list[int], upnp: bool) -> list[Finding]:
    out = []
    public = [s for s in dns if ipaddress.ip_address(s.split("%")[0]).is_global]
    if public:
        out.append(Finding("INFORMATIONAL", "UNKNOWN", "Public DNS resolver configured",
                           ", ".join(public) + "; encryption not verified",
                           "If you want private lookups, enable DNS over TLS or HTTPS."))
    if security is not None and (security in ("", "--") or "WEP" in security
                                 or security == "WPA1"):
        out.append(Finding("HIGH", "CONFIRMED", "Weak or open Wi-Fi security",
                           security or "open", "Use WPA3, or WPA2 with AES."))
    if 80 in ports and 443 not in ports:
        out.append(Finding("MEDIUM", "SUSPECTED", "Router web interface may lack HTTPS",
                           "Gateway port 80 open, 443 closed or filtered",
                           "Enable HTTPS administration if offered."))
    if upnp:
        out.append(Finding("LOW", "CONFIRMED", "Router answers UPnP discovery",
                           "UPnP description read; port mapping not tested",
                           "Disable UPnP if your applications do not need it."))
    return out
