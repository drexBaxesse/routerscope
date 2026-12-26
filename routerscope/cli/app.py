"""Terminal interface."""
import ipaddress
import json
import logging
import shutil
import sys
import webbrowser
from pathlib import Path
from urllib.parse import urlsplit

import typer
from rich.console import Console
from rich.markup import escape
from rich.panel import Panel
from rich.table import Table

from routerscope import __version__
from routerscope.router import browser, statuspage
from routerscope.core import audit, settings
from routerscope.intelligence import vulnerabilities
from routerscope.security import tls
from routerscope.core.models import NetworkInfo
from routerscope.devices import scan
from routerscope.discovery import services
from routerscope.discovery.network import collect
from routerscope.history import store
from routerscope.topology import graph
from routerscope.utils.command import CommandError
from routerscope.wifi import survey, web
from routerscope.router import identify, oui, probe
from routerscope.wifi import scan as wireless

TOOLS = (
    ("ip", "interfaces, routes, neighbours (required)", "iproute"),
    ("ping", "device discovery (required)", "iputils"),
    ("tracepath", "optional path check", "iputils"),
    ("nmcli", "DHCP details and nearby access points", "NetworkManager"),
    ("iw", "signal strength in dBm", "iw"),
    ("avahi-browse", "mDNS device names", "avahi-tools"),
)

app = typer.Typer(add_completion=False, help="RouterScope: audit your own network.")
console = Console()

MENU = dict(enumerate([
    "Complete Network Intelligence Audit + Master PDF Report", "Router Intelligence", "Connected Devices",
    "Network Topology Mapper", "Wi-Fi Heatmap", "HTTPS / TLS Certificate Analysis",
    "Security Assessment", "Privacy Assessment", "Vulnerability Intelligence",
    "Network Reconnaissance", "Audit History", "Settings", "Wireless Discovery"], 1))
AVAILABLE = set(MENU)


def safe(value: object) -> str:
    """Make network-supplied text (such as an SSID) safe to print."""
    lines = str(value).split("\n")  # keep our own line breaks
    return escape("\n".join("".join(c for c in x if c.isprintable()) for x in lines))


def table(title: str, columns: list[str], rows: list[list[object]]) -> None:
    if not rows:
        console.print(f"[dim]{title}: none observed[/]")
        return
    view = Table(*columns, title=title, title_justify="left")
    for row in rows:
        view.add_row(*(safe(cell) for cell in row))
    console.print(view)


def show_network(info: NetworkInfo) -> None:
    table("Interfaces", ["Name", "State", "MAC", "IPv4", "IPv6"], [
        [i.name, i.state, i.mac or "-", "\n".join(i.ipv4) or "-",
         "\n".join(i.ipv6) or "-"] for i in info.interfaces
    ])
    table("Routing table", ["Destination", "Gateway", "Interface", "Metric"], [
        [r.destination, r.gateway or "on-link", r.interface, r.metric]
        for r in info.routes
    ])
    table("DNS servers", ["Address"], [[s] for s in info.dns_servers])
    table("Active Wi-Fi", ["Interface", "SSID", "Channel", "Frequency"], [
        [w.interface, w.ssid or "(hidden)", w.channel, w.frequency] for w in info.wifi
    ])


def show_router(info: NetworkInfo) -> None:
    if not info.gateways:
        console.print("[yellow]No default gateway: nothing to identify.[/]")
        return
    gateway = info.gateways[0]  # IPv4 first, lowest metric
    report = identify.passive(gateway)
    console.print(safe(
        f"Target: {gateway.address} on {gateway.interface}. The check connects to TCP ports "
        f"{', '.join(map(str, probe.PORTS))}, requests web pages (HTTPS certificates are "
        "not verified), reads the scripts those pages load, and sends UPnP queries (one "
        "may go to the whole local network). No logins, no changes."))
    if typer.confirm("Is this your router or one you may assess? Run the check", default=False):
        identify.active(gateway, report)
    else:
        report.limitations.append("Active checks skipped: no connection was made.")
    table("Router evidence", ["Item", "Value", "Confidence", "Source"],
          [[f.name, f.value, f.confidence, f.source] for f in report.facts])
    table("Reachable TCP ports (from this computer)", ["Port", "Usual service"],
          [[p, probe.PORTS[p]] for p in report.services])
    table("Web responses", ["URL", "Status", "Server", "Title", "Auth"],
          [[p.url, p.status, p.server or "-", p.title or "-", p.auth or "-"]
           for p in report.pages])
    info.limitations += report.limitations
    ask_missing(report, gateway.mac)


def ask_missing(report: identify.RouterReport, mac: str | None) -> None:
    """Let the user supply what the router only shows after login."""
    have = {f.name for f in report.facts}
    missing = [(key, name) for key, name in (("router_model", "Model"),
               ("router_hardware", "Hardware revision"),
               ("router_firmware", "Firmware version")) if name not in have]
    if not missing or not sys.stdin.isatty():
        return
    console.print("Not found automatically. Copy from the router's label or admin page, "
                  "or press Enter to skip.")
    saved = False
    old = settings.load()["router_mac"]
    for key, name in missing:
        if value := typer.prompt(name, default="", show_default=False).strip():
            if not saved and mac and old and old != mac:
                for other in ("router_model", "router_hardware", "router_firmware"):
                    settings.save(other, "")
            settings.save(key, value)
            saved = True
    if saved:
        if mac:
            settings.save("router_mac", mac)
        console.print("Saved. It will appear in the next router check and audit.")


def choose_target(info):
    """Return a confirmed (subnet, interface, own address), or None."""
    targets = scan.candidates(info)
    if not targets:
        console.print("[yellow]No private /24 or smaller network is attached.[/]")
        return None
    for n, (subnet, interface, _) in enumerate(targets, 1):
        console.print(safe(f"[{n}] {subnet} on {interface}"))
    n = typer.prompt("Network to audit (0 cancels)", type=int, default=0)
    if not 1 <= n <= len(targets):
        return None
    console.print("This pings every address, connects to common TCP ports on each device, "
                  "reads web page titles and certificates from LAN devices, and queries UPnP.")
    if not typer.confirm("Do you own this network or have permission?", default=False):
        return None
    return targets[n - 1]


def topology_map() -> None:
    info = collect()
    target = choose_target(info)
    if not target:
        return
    subnet, interface, own = target
    devices = scan.discover(subnet, interface, own, info.limitations)
    gateway = next((g.address for g in info.gateways if g.interface == interface), None)
    stem = Path.home() / "routerscope-reports" / "topology-latest"
    console.print(safe(f"Map: {graph.write(stem, *graph.build(devices, gateway, own))}"))


@app.command()
def doctor() -> None:
    """Check which tools and data this computer has, and what is lost without them."""
    table("System check", ["Needed", "Status", "Used for", "Fedora package"], health())


def health() -> list[list[str]]:
    rows = [[tool, "found" if shutil.which(tool) else "MISSING", use, package]
            for tool, use, package in TOOLS]
    found = any(Path(p).is_file() for p in oui.DATABASES)
    rows.append(["OUI database", "found" if found else "MISSING", "vendor names", "hwdata"])
    try:
        adapters = survey.interfaces()
    except CommandError:
        adapters = []
    rows.append(["Wireless adapter", adapters[0] if adapters else "none seen",
                 "Wi-Fi scan and heatmap measurements", "-"])
    return rows


@app.command()
def wifi_add(name: str, x: int, y: int, dbm: int = typer.Option(None)) -> None:
    """Add one point to an existing survey (measured, or --dbm)."""
    try:
        item = survey.open_survey(name)
        readings = [{"dbm": dbm, "bssid": "manual", "source": "manual"}] if dbm is not None \
            else survey.capture()
        item.add(x, y, readings)
        console.print(safe(f"Saved {len(readings)} reading(s) at {x},{y}"))
    except (ValueError, OSError, CommandError) as exc:
        console.print(safe(f"Not saved: {exc}"))


@app.command()
def wifi_map(name: str, weak: int = typer.Option(None), reach: float = 0.12,
             power: float = 2.0, method: str = "idw") -> None:
    """Export one PNG heatmap per measured access point."""
    try:
        item = survey.open_survey(name)
        level = weak if weak is not None else int(settings.load()["weak_dbm"])
        if not item.rows():
            console.print("[yellow]This survey has no measurements yet. Add points first.[/]")
            return
        folder = Path.home() / "routerscope-reports"
        for radio in item.radios()[:8]:
            output = folder / f"heatmap-{item.name}-{radio.replace(':', '')}.png"
            note = item.render(output, level, radio, reach=reach, power=power, method=method)
            console.print(safe(f"{note}\nHeatmap: {output}"))
    except (ValueError, OSError, KeyError) as exc:
        console.print(safe(f"No heatmap: {exc}"))


def ask_floorplan(item: survey.Survey) -> bool:
    """Loop until a valid image is imported or the user presses Enter."""
    console.print("A floor plan is a PNG, JPG or WebP picture of your rooms: a drawing, "
                  "a photo of a sketch or an estate-agent plan.")
    while True:
        path = typer.prompt("Image path (Enter to cancel)", default="", show_default=False)
        path = path.strip().strip("'\"")
        if not path:
            return False
        try:
            item.set_floorplan(path)
            console.print(safe(f"Floor plan imported ({item.size()[0]}x{item.size()[1]})."))
            return True
        except (ValueError, OSError) as exc:
            console.print(safe(str(exc)))


def measure_in_browser(item: survey.Survey) -> None:
    server, url = web.create_server(item)
    console.print(safe(f"Open this page (Finish there, or Ctrl-C here):\n{url}"), soft_wrap=True)
    webbrowser.open(url)
    web.serve(server)


def measure_in_terminal(item: survey.Survey) -> None:
    width, height = item.size()
    console.print(safe(f"Plan is {width}x{height} pixels; (0,0) is top left. "
                       "Any image viewer shows pixel positions."))
    while True:
        position = typer.prompt("Position as x,y (Enter to stop)", default="", show_default=False)
        if not position:
            return
        value = typer.prompt("dBm (Enter to measure now)", default="", show_default=False)
        try:
            x, y = (int(v) for v in position.split(","))
            readings = [{"dbm": int(value), "bssid": "manual", "source": "manual"}] \
                if value else survey.capture()
            item.add(x, y, readings)
            console.print(safe(f"Saved {len(readings)} reading(s)."))
        except (ValueError, OSError, CommandError) as exc:
            console.print(safe(f"Not saved: {exc}"))


@app.command()
def wifi_survey() -> None:
    """Guided survey: create, import a floor plan, measure, export."""
    existing = survey.surveys()
    table("Surveys", ["Name", "Floor plan", "Readings"],
          [[s.name, "yes" if s.floorplan else "missing", len(s.rows())] for s in existing])
    name = typer.prompt("Survey name, new or existing (Enter to cancel)", default="",
                        show_default=False).strip()
    if not name:
        return
    try:
        item = survey.open_survey(name)
    except survey.SurveyError as exc:
        console.print(safe(str(exc)))
        return
    if name not in [s.name for s in existing]:
        if not typer.confirm(safe(f"No survey '{name}'. Create it?"), default=True):
            return
    if not item.floorplan and not ask_floorplan(item):
        console.print("Cancelled. Run option 5 again when you have the image.")
        return
    try:
        names = survey.interfaces()
        console.print(safe(f"Wireless adapter: {names[0]}" if names else
                           "No wireless adapter (Ethernet-only?): manual values only."))
    except CommandError as exc:
        console.print(safe(f"Automatic measurement unavailable: {exc}"))
    while True:
        console.print("\n[1] Measure by clicking on the plan  [2] Type positions  "
                      "[3] Generate heatmap  [4] Undo last point  [0] Back")
        choice = typer.prompt("Select", type=int, default=0)
        if choice == 0:
            return
        if choice == 1:
            measure_in_browser(item)
        elif choice == 2:
            measure_in_terminal(item)
        elif choice == 3:
            wifi_map(item.name, None, 0.12, 2.0, "idw")
        elif choice == 4:
            console.print("Removed." if item.undo() else "Nothing to undo.")


def full_audit() -> None:
    info = collect()
    target = choose_target(info)
    if not target:
        return
    rescan = typer.confirm("Run a fresh Wi-Fi scan? (sends probe requests)", default=False)
    online = typer.confirm("Look up CVEs online? (sends detected product names and versions "
                           "to NVD, downloads the CISA list)", default=False)
    external = typer.confirm("Check your public IP and first network hops? (contacts "
                             "api.ipify.org and api6.ipify.org, runs tracepath to 1.1.1.1)",
                             default=False)
    with console.status("Starting") as progress:
        path, summary, found = audit.run_audit(info, target, progress.update, rescan,
                                               online, external)
    console.print(safe(summary))
    table("Findings", ["Severity", "Finding"], [[f.severity, f.title] for f in found])
    console.print(safe(f"Report: {path}"))


def devices_view() -> None:
    info = collect()
    target = choose_target(info)
    if not target:
        return
    with console.status("Discovering"):
        found = scan.discover(*target, info.limitations)
    term = typer.prompt("Filter by text (Enter for all)", default="", show_default=False).lower()
    table("Devices", ["IP", "MAC", "Vendor", "Name", "Seen by", "Open TCP"], [
        row for d in found
        if term in " ".join(map(str, row := [d.ip, d.mac, d.vendor, d.name, d.method,
                                             d.ports])).lower()])


@app.command()
def certificate(host: str, port: int = 443) -> None:
    """Inspect the certificate of a private IPv4 service."""
    if not probe.is_local(host):
        console.print("[red]Only private IPv4 addresses are inspected.[/]")
        return
    if typer.confirm(safe(f"Connect to {host}:{port}?"), default=False):
        result = tls.inspect(host, port)
        table("Certificate", ["Field", "Value"], [list(i) for i in result.items()])
        table("Findings", ["Severity", "Finding"],
              [[f.severity, f.title] for f in tls.findings([], [result])])


def latest_section(title: str) -> None:
    """Show one section of the newest audit report."""
    reports = sorted((Path.home() / "routerscope-reports").glob("audit-*.json"))
    if not reports:
        console.print("[yellow]Run a full audit first (option 1).[/]")
        return
    rows = json.loads(reports[-1].read_text())["sections"].get(title, [])
    console.print(safe(f"From {reports[-1]}"))
    table(title, rows[0] if rows else [], rows[1:])


@app.command()
def vulnerabilities_update() -> None:
    """Download CVE data for your router CPE and products seen in the last audit."""
    wanted = Path.home() / audit.WANTED
    cpes = set(json.loads(wanted.read_text())) if wanted.exists() else set()
    if configured := settings.load()["router_cpe"]:
        cpes.add(configured)
    if not cpes:
        console.print(safe("No CPE known. Run an audit, or: routerscope configure router_cpe "
                           "cpe:2.3:o:VENDOR:PRODUCT:VERSION"))
        return
    for cpe in sorted(cpes):
        console.print(safe(cpe))
    if typer.confirm("Send these CPE names to NVD and download the CISA list?", default=False):
        for cpe in sorted(cpes):
            try:
                console.print(safe(f"{cpe}: {vulnerabilities.update(cpe)} record(s)"))
            except (OSError, ValueError, KeyError) as exc:
                console.print(safe(f"{cpe}: download failed: {exc}"))
    for cpe in sorted(cpes):
        console.print(safe(vulnerabilities.match(cpe)[1]))


@app.command()
def ap_add(address: str) -> None:
    """Tell RouterScope the address of your access point or repeater."""
    current = [a for a in settings.load()["known_aps"].split(",") if a]
    try:
        if not probe.is_local(address):
            raise ValueError("give a private IPv4 address")
        settings.save("known_aps", ",".join(dict.fromkeys([*current, address])))
        console.print(safe(f"{address} will be shown as declared by you."))
    except (ValueError, OSError) as exc:
        console.print(safe(f"Not saved: {exc}"))


@app.command()
def wireless_scan(rescan: bool = False) -> None:
    """List nearby access points (cached unless --rescan)."""
    try:
        points = wireless.collect(rescan)
    except CommandError as exc:
        console.print(safe(f"Wireless scan unavailable: {exc}"))
        return
    table("Access points", ["In use", "SSID", "BSSID", "Ch", "MHz", "Signal %", "Security",
                            "Vendor"],
          [["*" if p.in_use else "", p.ssid or "(hidden)", p.bssid, p.channel, p.frequency,
            p.signal, p.security or "open", p.vendor] for p in points])
    for title, rows in (("Shared SSIDs", wireless.groups(points)),
                        ("Channel overlap", wireless.channel_load(points))):
        table(title, rows[0], rows[1:])


@app.command()
def wan_check(address: str) -> None:
    """Test common TCP ports on ONE public address that is yours."""
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        ip = None
    if ip is None or ip.version != 4 or not ip.is_global:
        console.print("[red]Give a single public IPv4 address (no ranges or names).[/]")
        return
    console.print("Only test an address assigned to you, with your provider's terms in mind. "
                  "From inside your LAN the result may not match what outsiders see.")
    if typer.prompt("Type the address again to authorize", default="") != address:
        console.print("Cancelled: nothing was sent.")
        return
    table("Public address ports", ["Port", "Usual service", "State"],
          [[p, n, probe.port_state(address, p)] for p, n in services.PORTS.items()])


@app.command("router-login")
def router_login(url: str) -> None:
    """Log in yourself in a browser; RouterScope reads the versions. e.g. http://192.168.1.1"""
    host = urlsplit(url).hostname or ""
    try:
        private = ipaddress.ip_address(host).is_private
    except ValueError:
        private = False
    if not private:
        console.print("Use your router's private address, for example http://192.168.1.1")
        raise typer.Exit(1)
    try:
        found = browser.collect(url, lambda: typer.prompt(
            "Log in, open the status / device information page, then press Enter here",
            default="", show_default=False))
    except ImportError as exc:
        console.print("Install the browser support first: pip install playwright", markup=False)
        raise typer.Exit(1) from exc
    except Exception as exc:  # browser missing, router unreachable, window closed
        console.print(f"Browser failed: {exc}", markup=False)
        raise typer.Exit(1) from exc
    if not found.keys() & {"router_hardware", "router_firmware"}:
        console.print("No version found on that page. Run again and stay on the page that shows it.")
        raise typer.Exit(1)
    for key in ("router_model", "router_hardware", "router_firmware"):
        settings.save(key, found.get(key, ""))
        if key in found:
            console.print(f"{key}: {found[key]}", markup=False)
    console.print("Saved. Run the audit again.")


@app.command("router-import")
def router_import(file: Path) -> None:
    """Read model/hardware/firmware from a saved or copied router status page."""
    try:
        found = statuspage.parse(file.read_text(errors="replace"))
    except OSError as exc:
        console.print(f"Cannot read {file}: {exc}", markup=False)
        raise typer.Exit(1) from exc
    if not found:
        console.print("No model or version labels found. Copy the text of the Device "
                      "Information page into a .txt file and try that.")
        raise typer.Exit(1)
    for key in ("router_model", "router_hardware", "router_firmware"):
        settings.save(key, found.get(key, ""))  # never mix values from two routers
        if key in found:
            console.print(f"{key}: {found[key]}", markup=False)


@app.command()
def configure(key: str = "", value: str = "") -> None:
    """Show settings, or set one."""
    if key:
        settings.save(key, value)
    table("Settings", ["Key", "Value"], [list(i) for i in settings.load().items()])


def settings_menu() -> None:
    configure("", "")
    key = typer.prompt("Setting to change (Enter to skip)", default="", show_default=False)
    if key:
        configure(key, typer.prompt("Value", default="", show_default=False))


def show(choice: int) -> None:
    actions = {
        1: full_audit, 3: devices_view, 4: topology_map, 5: wifi_survey,
        6: lambda: certificate(typer.prompt("Private IPv4"), typer.prompt("Port", 443, type=int)),
        7: lambda: latest_section("Security findings"),
        8: lambda: latest_section("Privacy assessment"),
        9: vulnerabilities_update, 11: history, 12: settings_menu,
        13: lambda: wireless_scan(typer.confirm("Fresh scan?", default=False)),
    }
    try:
        if choice in actions:
            actions[choice]()
            return
        info = collect()
        (show_router if choice == 2 else show_network)(info)
        for note in info.limitations:
            console.print(f"[yellow]Limitation:[/] {safe(note)}")
    except KeyboardInterrupt:
        console.print("[yellow]Cancelled.[/]")
    except (OSError, ValueError, KeyError, CommandError) as exc:
        console.print(safe(f"Failed: {exc}"))


def menu() -> None:
    while True:
        lines = [f"\\[{n}] {name}" for n, name in MENU.items()]
        console.print(Panel("\n".join([*lines, "\\[0] Exit"]),
                            title="ROUTERSCOPE", subtitle="Network Security Intelligence"))
        choice = typer.prompt("Select", type=int)
        if choice == 0:
            return
        if choice in AVAILABLE:
            show(choice)
        else:
            console.print("[yellow]Unknown option.[/]")


@app.command()
def history() -> None:
    """List the last 20 audits."""
    table("Audit history", ["Time (UTC)", "Subnet", "Devices"],
          [[t, s, len(json.loads(d))] for t, s, d in store.audits()])


@app.callback(invoke_without_command=True)
def main(ctx: typer.Context,
         version: bool = typer.Option(False, "--version", help="Show the version.")) -> None:
    """Open the interactive menu when no command is given."""
    if version:
        console.print(f"RouterScope {__version__}")
        return
    try:
        log = Path.home() / ".local/state/routerscope/routerscope.log"
        log.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        logging.basicConfig(filename=log, format="%(asctime)s %(levelname)s %(message)s")
        logging.getLogger("routerscope").setLevel(logging.DEBUG)
    except OSError:
        pass  # logging is optional
    if ctx.invoked_subcommand is None:
        menu()


@app.command()
def network() -> None:
    """Show interfaces, routes, DNS and Wi-Fi."""
    show(10)


@app.command()
def router() -> None:
    """Identify the router (asks before connecting)."""
    show(2)


@app.command()
def audit_network() -> None:
    """Complete audit of one confirmed network, saved as a master PDF."""
    full_audit()
