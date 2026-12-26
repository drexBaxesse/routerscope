"""Combine evidence about the gateway into sourced facts."""
import http.client
import socket
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field

from routerscope.core import settings
from routerscope.core.models import Gateway
from routerscope.devices import announce
from routerscope.discovery import identity as identity_
from routerscope.discovery import infrastructure, services
from routerscope.discovery.network import parse_neighbours
from routerscope.intelligence import latestfw
from routerscope.router import fingerprint, hardware, oui, probe
from routerscope.utils.command import CommandError, run


@dataclass(frozen=True)
class Fact:
    name: str
    value: str
    source: str
    confidence: str


@dataclass
class RouterReport:
    facts: list[Fact] = field(default_factory=list)
    services: list[int] = field(default_factory=list)
    pages: list[probe.Page] = field(default_factory=list)
    limitations: list[str] = field(default_factory=list)


def parse_dhcp(text: str) -> dict[str, str]:
    """Parse 'DHCP4.OPTION[n]:key = value' lines from nmcli."""
    options = {}
    for line in text.splitlines():
        key, found, value = line.partition(":")[2].partition(" = ")
        if found:
            options[key.strip()] = value.strip()
    return options


def passive(gateway: Gateway) -> RouterReport:
    """Local information only; sends nothing."""
    report = RouterReport()
    add = report.facts.append
    add(Fact("Gateway IP", gateway.address, "routing table", "CONFIRMED"))
    try:
        dhcp = parse_dhcp(run(["nmcli", "-t", "-f", "DHCP4.OPTION", "device",
                               "show", gateway.interface]))
        for key, label in (("dhcp_server_identifier", "DHCP server"),
                           ("domain_name_servers", "DHCP-offered DNS"),
                           ("domain_name", "DHCP domain"),
                           ("dhcp_lease_time", "DHCP lease (seconds)")):
            if key in dhcp:
                add(Fact(label, dhcp[key], "current DHCP lease", "CONFIRMED"))
    except CommandError as exc:
        report.limitations.append(f"DHCP details unavailable: {exc}")
    add_vendor(report, gateway.mac)
    add_declared(report, gateway.mac)
    return report


def add_declared(report: RouterReport, mac: str | None = None) -> None:
    """Values you copied from the router's label or admin page."""
    try:
        saved = settings.load()
    except (OSError, ValueError) as exc:
        report.limitations.append(f"Settings unreadable: {exc}")
        return
    if mac and saved["router_mac"] and saved["router_mac"] != mac:
        return  # values saved for a different router
    for key, name in (("router_model", hardware.MODEL),
                      ("router_hardware", hardware.HARDWARE),
                      ("router_firmware", hardware.FIRMWARE)):
        if saved[key]:
            report.facts.append(Fact(name, saved[key], "declared by you", "HIGH CONFIDENCE"))


def add_vendor(report: RouterReport, mac: str | None) -> None:
    if not mac:
        return
    report.facts.append(Fact("Gateway MAC", mac, "neighbour table", "CONFIRMED"))
    vendor, source = oui.lookup(mac)
    if vendor:
        report.facts.append(Fact("MAC vendor (not the model)", vendor, source, "HIGH CONFIDENCE"))
    else:
        report.limitations.append(f"MAC vendor unknown: {source}")


def active(gateway: Gateway, report: RouterReport, ports: list[int] | None = None) -> None:
    """Probe the gateway. Call only after the user has confirmed."""
    host = gateway.address
    if not probe.is_local(host):
        report.limitations.append(f"{host} is not a private IPv4 address: not probed.")
        return
    report.services = probe.open_ports(host) if ports is None else ports

    if not gateway.mac:  # connecting may have filled the neighbour table
        try:
            table = parse_neighbours(run(["ip", "-j", "neigh", "show"]))
            add_vendor(report, table.get((host, gateway.interface)))
        except (CommandError, ValueError) as exc:
            report.limitations.append(f"Gateway MAC unavailable: {exc}")

    for port in report.services:
        if port not in (80, 443, 8080, 8443):
            continue
        scheme = "https" if port in (443, 8443) else "http"
        try:
            report.pages.append(probe.fetch_page(f"{scheme}://{host}:{port}/"))
            for name, value, source in fingerprint.detect(f"{scheme}://{host}:{port}"):
                if not any(f.name == name and f.value == value for f in report.facts):
                    report.facts.append(Fact(name, value, source, "SUSPECTED"))
        except (OSError, ValueError, http.client.HTTPException) as exc:
            report.limitations.append(f"Port {port} web check failed: {exc}")
    if any(p.status in (401, 403) for p in report.pages):
        report.limitations.append(
            "A page requires authentication or refused access; RouterScope stops there.")

    try:
        identity, url = find_upnp(host)
        labels = {"manufacturer": "Manufacturer", "modelName": "Model",
                  "modelNumber": "Model number", "modelDescription": "Description",
                  "friendlyName": "Device name",
                  "hardwareVersion": hardware.HARDWARE,
                  "firmwareVersion": hardware.FIRMWARE,
                  "softwareVersion": hardware.FIRMWARE}
        report.facts += [Fact(labels[k], v, f"self-reported via UPnP {url}",
                              "SUSPECTED") for k, v in identity.items()]
        report.facts += [Fact(k, v, "UPnP IGD query", "SUSPECTED")
                         for k, v in probe.igd(url).items()]
    except (OSError, ValueError, ET.ParseError, http.client.HTTPException) as exc:
        report.limitations.append(
            f"UPnP identification got no usable answer ({exc}). "
            "This does not prove UPnP is disabled.")

    add_recognition(host, report)


def find_upnp(host: str) -> tuple[dict[str, str], str]:
    """Ask the router directly; if it stays silent, ask by multicast as well."""
    try:
        return probe.upnp_identity(host)
    except (OSError, ValueError, ET.ParseError, http.client.HTTPException) as first:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.connect((host, 1900))  # sends nothing; selects our own address
            own = sock.getsockname()[0]
        for entry in sorted(announce.ssdp(own).get(host, ())):
            if " | " in entry:
                url = entry.split(" | ", 1)[1]
                if fields := infrastructure.describe(url, host):
                    fields.pop("deviceTypes", None)
                    return fields, url
        raise first


def add_recognition(host: str, report: RouterReport) -> None:
    """Hardware and firmware stated by web pages and the SSH banner."""
    def add(name, value, source):
        if not any(f.name == name and f.value == value for f in report.facts):
            report.facts.append(Fact(name, value, source, "SUSPECTED"))

    for page in report.pages:
        for name, value in page.details:
            add(name, value, f"stated by web page {page.url}")
        for item in hardware.components(page.server):
            add(hardware.SOFTWARE, item, f"Server header of {page.url}")
    if 22 in report.services:
        for item in hardware.components(services.banner(host, 22)):
            add(hardware.SOFTWARE, item, "SSH banner")

    if not any(f.name == "Model" for f in report.facts):
        for page in report.pages:
            if model := identity_.model_from_title(page.title):
                add(hardware.MODEL, model, f"inferred from page title of {page.url}")

    names = {f.name for f in report.facts}
    if "Model" not in names:
        report.limitations.append(
            "Model not identified. Check the page titles, the router label or its admin page.")
    model = next((f.value for f in report.facts if f.name == hardware.MODEL), "")
    vendor = next((f.value for f in report.facts if f.name == "Manufacturer"), "")
    if model and vendor and not any(f.name == "Latest published firmware" for f in report.facts):
        try:
            found = latestfw.latest_published(vendor, model)
        except Exception as exc:  # never let a web lookup break the audit
            found = None
            report.limitations.append(f"Latest-firmware lookup failed: {exc}")
        if found:
            version, page = found
            report.facts.append(Fact(
                "Latest published firmware", version,
                f"{vendor}'s support page for {model}; NOT the version installed on your router",
                "UNVERIFIED"))
        else:
            report.limitations.append(
                f"No published firmware found for {vendor} {model}. Either the vendor does not "
                "list it publicly (common for carrier-supplied gateways), or this vendor is not "
                "yet supported by the lookup.")
    for name, key in ((hardware.HARDWARE, "router_hardware"),
                      (hardware.FIRMWARE, "router_firmware")):
        values = {f.value for f in report.facts if f.name == name}
        if not values:
            report.limitations.append(
                f"{name} not exposed without a login. Open the router status page in your "
                f"browser, or run: routerscope router-login http://ROUTER_IP "
                f"(or: routerscope configure --key {key} --value VALUE)")
        elif len(values) > 1:
            report.limitations.append(
                f"Sources disagree on {name.lower()}: {', '.join(sorted(values))}.")
