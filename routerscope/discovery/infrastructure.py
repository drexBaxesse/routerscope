"""Find access points, repeaters and mesh nodes from the wired side.

A bridge-mode access point that advertises nothing looks like any other host,
and one without an address on this subnet cannot be seen at all.
"""
import http.client
import re
import xml.etree.ElementTree as ET
from urllib.parse import urlsplit

from routerscope.router import probe
from routerscope.utils.mac import relation

ROLES = (
    ("Repeater", r"repeater|extender|range.?ext|\bRE\d{3}\b"),
    ("Mesh node", r"\bmesh\b|\bdeco\b|\borbi\b|\beero\b|\bvelop\b"),
    ("Wireless bridge", r"wireless bridge|bridge mode"),
    ("Access point", r"access.?point|wireless ap|\bwap\b|\bap[-_ ]|[-_]ap\b|unifi|\buap\b|\btl-wa\d"),
)
# consumer router model lines: seen on a non-gateway host, it is probably bridging
ROUTER_MODELS = re.compile(r"\brouter\b|\barcher[ _-]?[a-z]{1,3}\d|\btl-wr\d|\bnighthawk\b", re.I)
NETWORK_VENDORS = re.compile(
    r"tp-link|ubiquiti|netgear|d-link|zyxel|mikrotik|tenda|mercusys|aruba|ruckus|cisco|"
    r"linksys|huawei|zte|sagemcom|asustek|cudy|engenius|eero", re.I)


def describe(location: str, responder: str) -> dict[str, str]:
    """Fetch a UPnP description, only from the device that advertised it."""
    url = urlsplit(location)
    if url.scheme != "http" or url.hostname != responder or not probe.is_local(responder):
        return {}
    try:
        status, _, body = probe._open(location)
        if status != 200:
            return {}
        fields = probe.parse_description(body)
        fields["deviceTypes"] = " ".join(re.findall(r"<deviceType>([^<]+)</deviceType>", body))
        return fields
    except (OSError, ValueError, ET.ParseError, http.client.HTTPException):
        return {}


def identify(devices, descriptions: dict[str, dict], texts: dict[str, list[tuple[str, str]]],
             points, gateway: str | None, declared: set[str]) -> list[dict]:
    """texts maps IP to (source, text) observations such as page titles."""
    found = []
    for d in devices:
        upnp = descriptions.get(d.ip, {})
        observations = list(texts.get(d.ip, []))
        if d.name:
            observations.append(("hostname", d.name))
        said = " ".join(upnp.get(k, "") for k in
                        ("friendlyName", "modelName", "modelDescription"))
        if said.strip():
            observations.append(("UPnP description", said))
        role, evidence, sources = "", [], set()
        for name, pattern in ROLES:
            for source, text in observations:
                if re.search(pattern, text, re.I):
                    role = role or name
                    sources.add(source)
                    evidence.append(f"{source}: {text.strip()[:80]}")
        types_ = upnp.get("deviceTypes", "")
        declares = "WLANAccessPoint" in types_
        router_product = bool(any(ROUTER_MODELS.search(t) for _, t in observations)) or \
            "InternetGatewayDevice" in types_
        links = {p.bssid: relation(d.mac, p.bssid) for p in points}
        radios = [b for b, kind in links.items() if kind == "identical"]
        near = [b for b, kind in links.items() if kind == "adjacent"]
        if radios:
            sources.add("BSSID")
            evidence.append(f"wireless observation: BSSID equals this MAC ({', '.join(radios)})")
        if near:  # suggestive only; it cannot raise a device above 'Possible' by itself
            evidence.append(f"address relationship, not proof: BSSID {', '.join(near)} is "
                            "numerically adjacent to this MAC")
        gear = bool(d.vendor and NETWORK_VENDORS.search(d.vendor))
        web = bool({80, 443, 8080, 8443} & set(d.ports))
        if gear:
            evidence.append(f"manufacturer match only: {d.vendor}")
        if d.ip == gateway:
            role, level = "Main router", "Confirmed"
            evidence.insert(0, "default route of this computer")
        elif d.ip in declared:
            level, role = "Confirmed (declared by you)", role or "Access point"
            evidence.append("listed in your known_aps setting")
        elif declares and "InternetGatewayDevice" not in types_:
            role, level = role or "Access point", "Confirmed (self-declared)"
            evidence.append("UPnP device type WLANAccessPointDevice")
        elif router_product and not role:
            role = "Access point"
            level = "Possible" if "InternetGatewayDevice" in types_ else "Probable"
            evidence.append("a router product that is not the gateway answers on this subnet, "
                            "so it is likely bridging (AP mode); repeater or mesh mode and a "
                            "secondary router are not excluded")
        elif len(sources) >= 2 or (sources and gear):
            level = "Probable"
        elif sources or near or (gear and web):
            level = "Possible"
        else:
            continue
        found.append({
            "ip": d.ip, "mac": d.mac, "vendor": d.vendor, "name": d.name,
            "model": " ".join(filter(None, (upnp.get("manufacturer"), upnp.get("modelName"),
                                            upnp.get("modelNumber")))),
            "role": role or "Unknown", "level": level,
            "bssids": " ".join(radios + near), "evidence": "; ".join(evidence)})
    return found
