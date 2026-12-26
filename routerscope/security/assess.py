"""Exposure findings from observed service states and router-reported data."""
import ipaddress
from dataclasses import replace

from routerscope.core.models import Finding, Service

RISKY = {  # port: (severity, name, impact, remedy)
    445: ("MEDIUM", "SMB file sharing", "Shares may be reachable by any LAN client.",
          "Disable SMB if unused; require passwords and SMB2 or later."),
    3389: ("MEDIUM", "Remote Desktop", "Remote login surface for LAN clients.",
           "Disable if unused; limit which hosts may connect."),
    5900: ("MEDIUM", "VNC", "Screen access; many VNC setups are unencrypted.",
           "Disable if unused or tunnel it over SSH."),
    554: ("LOW", "RTSP video stream", "A camera stream may be viewable on the LAN.",
          "Check that the stream requires authentication."),
}
IMPACT = {23: "Telnet sends passwords in clear text.", 21: "FTP sends passwords in clear text."}


def services(found: list[Service], gateway: str | None) -> list[Finding]:
    out = []
    open_ = {(s.host, s.port) for s in found if s.state == "open"}
    for host, port in sorted(open_):
        if port in RISKY:
            severity, name, impact, remedy = RISKY[port]
            out.append(Finding(severity, "SUSPECTED", f"{name} port open on {host}",
                               f"TCP {port} accepted a connection", remedy, host,
                               "Configuration weakness", "TCP connect", impact))
    if gateway and (gateway, 80) in open_:
        both = (gateway, 443) in open_ or (gateway, 8443) in open_
        out.append(Finding(
            "LOW" if both else "MEDIUM", "SUSPECTED", "Router offers plain HTTP",
            "TCP 80 accepted a connection" + ("" if both else "; no HTTPS port open"),
            "Use HTTPS administration and disable HTTP if the router allows it.", gateway,
            "Configuration weakness", "TCP connect only; login transport not checked",
            "An administration password sent over HTTP can be read on the LAN."))
    return out


def wan(address: str) -> list[Finding]:
    """Interpret the WAN address the router itself reported."""
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return []
    if ip.is_global:
        return []
    shared = ip in ipaddress.ip_network("100.64.0.0/10")
    return [Finding(
        "INFORMATIONAL", "SUSPECTED",
        "Carrier-grade NAT indicated" if shared else "Router WAN address is not public",
        f"Router reports {address}", "No action needed unless you expect inbound access; "
        "otherwise check the upstream modem or ask your provider.", "router",
        "Unverified finding", "router self-report", "There is probably a second NAT upstream.")]


def enrich(findings: list[Finding]) -> list[Finding]:
    """Fill device, method and impact on the older certificate and port findings."""
    out = []
    for f in findings:
        device = f.device or f.title.rsplit(" on ", 1)[-1].split(":")[0]
        port = 23 if f.title.startswith("Telnet") else 21 if f.title.startswith("FTP") else 0
        out.append(replace(
            f, device=device, method=f.method or ("TCP connect" if port else "TLS handshake"),
            impact=f.impact or IMPACT.get(port, "The connection lacks protection against renegotiation attacks."
                                          if "renegotiation" in f.title
                                          else "Clients cannot rely on this certificate.")))
    return out
