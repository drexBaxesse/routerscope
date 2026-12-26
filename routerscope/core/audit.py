"""Master audit: run every subsystem once, share results, write one report."""
import http.client
import ipaddress
import json
import ssl
from dataclasses import asdict
from datetime import datetime
from pathlib import Path

from routerscope.core import settings
from routerscope.core.models import Finding
from routerscope.core.results import Session, Skipped, Unavailable
from routerscope.database import db
from routerscope.devices import announce, classify, scan
from routerscope.discovery import identity as identification_
from routerscope.discovery import infrastructure, services, wan
from routerscope.history import store
from routerscope.intelligence import vulnerabilities
from routerscope.intelligence.applicability import CATEGORIES
from routerscope.privacy import checks
from routerscope.reporting import export, pdf
from routerscope.router import hardware, identify, probe
from routerscope.security import assess, tls
from routerscope.topology import graph
from routerscope.utils.command import CommandError
from routerscope.wifi import scan as wireless
from routerscope.wifi import survey

RANK = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFORMATIONAL"]
RULED_OUT = ("Not applicable", "Patched locally")
# what a reader needs first; everything else keeps its collection order
LEADING = ("Remediation recommendations", "Security findings", "Privacy assessment")
WANTED = ".cache/routerscope/wanted.json"
HARDWARE = ("Manufacturer", "Model", "Model number", "Hardware", "Firmware",
            "Firmware version", "Description", "System description")


def run_audit(info, target, status=lambda text: None, rescan=False, online=False,
              external=False):
    """No router login is used. online: NVD/CISA lookups. external: public IP check."""
    subnet, interface, own = target
    network = ipaddress.ip_network(subnet)
    gateway = next((g for g in info.gateways if g.interface == interface), None)
    gw = gateway.address if gateway else None
    stamp = f"{datetime.now():%Y%m%d-%H%M%S}"
    folder = Path.home() / "routerscope-reports"
    session = Session(status)
    # data shared between modules, so nothing is collected twice
    devices, found_services, certificates, points, found, private = [], [], [], [], [], []
    heard: dict[str, list[str]] = {}
    types: dict = {}
    router = identify.RouterReport()
    links: list = []
    pictures: list = []
    matches: list = []
    cpes: dict = {}
    aps: list = []
    descriptions: dict = {}
    texts: dict[str, list] = {}
    pages: dict[str, list] = {}

    def inside(address: str) -> bool:
        try:
            return ipaddress.ip_address(address) in network
        except ValueError:
            return False

    def lan(m):
        m.tables["Network interfaces"] = [["Interface", "State", "MAC", "IPv4", "IPv6"]] + [
            [i.name, i.state, i.mac or "", " ".join(i.ipv4), " ".join(i.ipv6)]
            for i in info.interfaces]
        m.tables["Routing tables"] = [["Destination", "Gateway", "Interface", "Metric"]] + [
            [r.destination, r.gateway or "on-link", r.interface, str(r.metric)]
            for r in info.routes]
        m.tables["DNS configuration"] = [["Server", "Source"]] + [
            [s, "this computer's resolver"] for s in info.dns_servers]
        m.errors += info.limitations
        if not info.interfaces:
            raise Unavailable("no local interface information")

    def discovery(m):
        devices.extend(scan.discover(subnet, interface, own, m.limitations, False))

    def announced(label, source):
        def work(m):
            replies = source()
            known = {d.ip for d in devices}
            for ip, names in replies.items():
                if not inside(ip):
                    continue
                if ip not in known:
                    devices.append(scan.Device(ip, method=label))
                heard.setdefault(ip, []).extend(sorted(names))
            m.tables[f"{label} announcements"] = [["Address", "Announcement"]] + [
                [ip, n] for ip, names in replies.items() if inside(ip) for n in sorted(names)]
        return work

    def service_scan(m):
        found_services.extend(services.analyse([d.ip for d in devices]))
        if not found_services:
            raise Unavailable("no eligible IPv4 targets")
        rows = [["Host", "Open", "Filtered (no answer)", "Closed (refused)", "Unreachable"]]
        for d in devices:
            d.ports = sorted({*d.ports, *(s.port for s in found_services
                                          if s.host == d.ip and s.state == "open")})
            mine = [s for s in found_services if s.host == d.ip]
            if mine:
                rows.append([d.ip] + [", ".join(str(s.port) for s in mine if s.state == state)
                                      for state in ("open", "filtered", "closed", "unreachable")])
        m.tables["TCP port states"] = rows
        m.tables["Service identification"] = [["Host", "Port", "Service", "Product", "Evidence"]] + [
            [s.host, str(s.port), s.name, f"{s.product} {s.version}".strip(), s.evidence]
            for s in found_services if s.state == "open"]
        m.limitations.append(f"TCP only, ports {', '.join(map(str, services.PORTS))}.")

    def identification(m):
        if not gateway or not probe.is_local(gw):
            raise Unavailable("no private IPv4 gateway on this interface")
        base = identify.passive(gateway)
        ports = [s.port for s in found_services if s.host == gw and s.state == "open"]
        identify.active(gateway, base, ports if found_services else None)
        router.facts[:0] = base.facts
        m.limitations += base.limitations
        m.tables["Router web responses"] = [["URL", "Status", "Server", "Title"]] + [
            [p.url, str(p.status), p.server, p.title] for p in base.pages]

    def certificate_scan(m):
        wanted = [int(p) for p in settings.load()["tls_ports"].split(",")]
        for d in devices:
            if not probe.is_local(d.ip):
                continue
            for port in wanted:
                if port in d.ports or (port not in services.PORTS
                                       and probe.port_state(d.ip, port) == "open"):
                    try:
                        certificates.append(tls.inspect(d.ip, port))
                    except (OSError, ssl.SSLError, ValueError, IndexError) as exc:
                        m.errors.append(f"{d.ip}:{port}: {exc}")
        m.tables["HTTPS and TLS certificates"] = [["Field", "Value"]] + [
            [k, v] for c in certificates for k, v in c.items()]
        if not certificates and not m.errors:
            m.detail = "no TLS service found on the configured ports"

    def wifi(m):
        points.extend(wireless.collect(rescan))
        m.tables["Wireless access points"] = [["SSID", "BSSID", "Band", "Channel", "Security",
                                               "Vendor"]] + [
            [p.ssid or "(hidden)", p.bssid, p.band, str(p.channel), p.security or "open",
             p.vendor] for p in points]
        m.tables["Potential repeaters and mesh (shared SSIDs)"] = wireless.groups(points)
        if not points:
            raise Unavailable("no radio scan results (no wireless adapter, or radio off). "
                              "Wired-side access point evidence is still reported.")

    def channels(m):
        if not points:
            raise Unavailable("needs a radio scan from a wireless adapter")
        m.tables["Channel analysis"] = wireless.channel_table(points)
        m.limitations.append("Overlap is estimated from the channel plan. Interference and "
                             "airtime use were not measured.")

    def web(m):
        for d in devices:
            if d.ip == gw or not probe.is_local(d.ip):
                continue
            for port in (p for p in d.ports if p in (80, 443, 8080, 8443)):
                url = f"{'https' if port in (443, 8443) else 'http'}://{d.ip}:{port}/"
                try:
                    page = probe.fetch_page(url)
                except (OSError, ValueError, http.client.HTTPException) as exc:
                    m.errors.append(f"{url}: {exc}")
                    continue
                texts.setdefault(d.ip, []).append(("web page", f"{page.title} {page.server}"))
                pages.setdefault(d.ip, []).append(page)
        m.tables["Web interface metadata"] = [["Host", "Title and server"]] + [
            [ip, text] for ip, seen_ in texts.items() for _, text in seen_]

    def infra(m):
        for ip, names in heard.items():
            for name in names:
                if name.startswith("SSDP") and " | " in name:
                    fields = infrastructure.describe(name.split(" | ", 1)[1], ip)
                    old = descriptions.get(ip, {})
                    if fields:
                        kinds = f"{old.get('deviceTypes', '')} {fields.get('deviceTypes', '')}"
                        descriptions[ip] = {**fields, **old, "deviceTypes": kinds.strip()}
                elif name.startswith("mDNS"):
                    texts.setdefault(ip, []).append(("mDNS", name[5:]))
        for c in certificates:
            texts.setdefault(c["Endpoint"].rsplit(":", 1)[0], []).append(
                ("TLS certificate", c.get("Subject", "")))
        for page in router.pages:
            texts.setdefault(gw, []).append(("web page", f"{page.title} {page.server}"))
        declared = set(filter(None, settings.load()["known_aps"].split(",")))
        aps.extend(infrastructure.identify(devices, descriptions, texts, points, gw, declared))
        m.tables["Access points, repeaters and mesh"] = [
            ["Address / MAC", "Role", "Classification", "Model (as reported)", "Evidence"]] + [
            [f"{a['ip']} {a['mac']} {a['vendor']}", a["role"], a["level"], a["model"],
             a["evidence"]] for a in aps]
        m.tables["UPnP device descriptions"] = [["Host", "Field", "Value"]] + [
            [ip, k, v] for ip, fields in descriptions.items() for k, v in fields.items()]
        missing = sorted(declared - {d.ip for d in devices})
        m.errors += [f"declared access point {ip} did not answer" for ip in missing]
        m.limitations.append("A silent bridge-mode access point is indistinguishable from a "
                             "host; one on another subnet or without an IP is invisible. "
                             "Declare yours with: routerscope ap-add ADDRESS")

    def wan_check(m):
        rows = [["Observation", "Value", "Basis"]]
        reported = next((f.value for f in router.facts if f.name == "WAN address"), "")
        rows += [[f.name, f.value, "router-reported (UPnP)"] for f in router.facts
                 if f.name.startswith("WAN")]
        if external:
            for family in wan.SERVICES:
                try:
                    address = wan.external_address(family)
                    rows.append([f"Public {family}", address,
                                 f"externally observed by {wan.SERVICES[family]}"])
                    if family == "IPv4" and reported and reported != address:
                        rows.append(["NAT", "router WAN address differs from public address",
                                     "inferred: a second NAT or VPN is likely"])
                except (OSError, ValueError) as exc:
                    m.errors.append(f"{family} external check failed: {exc}")
            try:
                hops = wan.first_hops()
                rows.append(["First IPv4 hops", " > ".join(hops) or "no replies",
                             "directly observed (tracepath)"])
                if len(wan.private_hops(hops)) > 1:
                    rows.append(["NAT", "several private hops before the Internet",
                                 "inferred: possible double NAT or routed upstream"])
            except CommandError as exc:
                m.errors.append(str(exc))
        else:
            m.limitations.append("Public IP and path were not checked (not enabled).")
        rows += [["DNS resolver", s, "local configuration"] for s in info.dns_servers]
        m.tables["WAN assessment"] = rows
        m.limitations.append("The router's internal WAN configuration is not available "
                             "without a login, and no public address was scanned.")

    summaries: dict = {}

    def heatmaps(m):
        rows = [["Survey", "Access point", "Points", "Measured between"]]
        for item in survey.surveys():
            if not item.floorplan or not item.rows():
                m.limitations.append(f"Survey '{item.name}' has no "
                                     f"{'measurements' if item.floorplan else 'floor plan'}.")
                continue
            try:
                summaries[item.name] = item.summary(int(settings.load()["weak_dbm"]))
                for radio in item.radios()[:3]:
                    output = folder / f"audit-{stamp}-{item.name}-{radio.replace(':', '')}.png"
                    note = item.render(output, int(settings.load()["weak_dbm"]), radio)
                    times = sorted(r["time"] for r in item.rows() if r["bssid"] == radio)
                    pictures.append((f"Wi-Fi heatmap: {item.name}, {radio}", output))
                    rows.append([item.name, note, str(len(times)), f"{times[0]} - {times[-1]}"])
            except (OSError, ValueError, KeyError) as exc:
                m.errors.append(f"{item.name}: {exc}")
        m.tables["Wi-Fi survey summary"] = rows
        if len(rows) == 1 and not m.errors:
            raise Skipped("no survey with a floor plan and measurements (menu option 5)")

    def vulnerability(m):
        for s in found_services:
            if s.state == "open" and (cpe := vulnerabilities.banner_cpe(s.product, s.version)):
                cpes.setdefault(cpe, ("banner", []))[1].append(f"{s.host}:{s.port}")
        if configured := settings.load()["router_cpe"]:
            cpes[configured] = ("declared", [gw or "router"])
        wanted = Path.home() / WANTED
        wanted.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        wanted.write_text(json.dumps(sorted(cpes)))
        if not cpes:
            raise Unavailable("no matching vulnerability data: no product and version identified")
        rows = [["CPE", "Observed on", "Basis", "Result"]]
        for cpe, (basis, where) in cpes.items():
            if online:
                try:
                    vulnerabilities.update(cpe)
                except (OSError, ValueError, KeyError) as exc:
                    m.errors.append(f"download for {cpe} failed: {exc}")
            for device_ in where:  # classified per service: systems differ
                host = device_.split(":")[0]
                product = cpe.split(":")[4]
                hits, note = vulnerabilities.match(
                    cpe, device=device_, basis=basis,
                    os_name=classify.os_hint(host, found_services).split(" (")[0]
                    .replace("unknown", ""),
                    fixed=vulnerabilities.installed_fixes(product, cpe.split(":")[5] + (
                        cpe.split(":")[6] if cpe.count(":") > 5 else "")) if host == own
                    else frozenset())
                matches.extend(hits)
                rows.append([cpe, device_, basis, note])
        m.tables["Vulnerability intelligence"] = rows
        grouped: dict = {}
        ruled_out: dict = {}
        for f in matches:  # one row per CVE and verdict, listing each service
            if f.category in RULED_OUT:  # summarised, so real leads are not buried
                reason = f.evidence.split(". cpe:")[0]
                ruled_out.setdefault((f.category, f.device, reason), []).append(
                    f.title.split()[0])
                continue
            grouped.setdefault((f.title, f.category), []).append(f)

        def order(entry):
            (_, category), hits_ = entry
            return (CATEGORIES.index(category), "KEV" not in entry[0][0],
                    -hits_[0].score, entry[0])

        m.tables["CVE applicability and evidence"] = [
            ["CVE", "Severity", "Category / confidence", "Device and service", "Why"]] + [
            [title, hits_[0].severity,
             f"{category}; {' / '.join(sorted({f.confidence for f in hits_}))}",
             ", ".join(sorted({f.device for f in hits_})),
             f"{hits_[0].evidence} {' '.join(hits_[0].references)}"]
            for (title, category), hits_ in sorted(grouped.items(), key=order)]
        m.tables["CVEs ruled out"] = [["Category", "Device", "Why", "CVEs"]] + [
            [category, device_, reason, ", ".join(ids[i:i + 60])]
            for (category, device_, reason), ids in sorted(ruled_out.items())
            for i in range(0, len(ids), 60)]
        m.limitations.append("'Confirmed applicable' is never assigned automatically: it needs "
                             "verification on the device. Distribution advisory feeds are not "
                             "downloaded.")
        missing = sum("not downloaded" in r[3] for r in rows[1:])
        if missing:
            m.status, m.detail = "partial", f"{missing} of {len(rows) - 1} service(s) have no data"

    def security(m):
        found.extend(assess.enrich(tls.findings(devices, certificates)))
        found.extend(assess.services(found_services, gw) + wireless.findings(points))
        for fact in router.facts:
            if fact.name == "WAN address":
                found.extend(assess.wan(fact.value))
        open_ipv6 = sorted({a for d in devices for a in [d.ip, *d.ipv6]
                            if ":" in a and ipaddress.ip_address(a.split("%")[0]).is_global})
        if open_ipv6:
            found.append(Finding(
                "INFORMATIONAL", "CONFIRMED", "Devices have global IPv6 addresses",
                ", ".join(open_ipv6[:8]), "Check that the router firewalls inbound IPv6.",
                "LAN", "Unverified finding", "neighbour and interface tables",
                "Reachability from the Internet was not tested."))
        # one finding per service; the individual CVEs stay in the CVE table
        by_service: dict = {}
        for f in matches:
            if f.category not in RULED_OUT:
                by_service.setdefault(f.device, []).append(f)
        for where, hits in by_service.items():
            likely = [f for f in hits if f.category == "Potentially applicable"]
            kev = sum("KEV" in f.title for f in hits)
            if likely:  # capped: nothing here has been verified on the device
                worst = min((RANK.index(f.severity) for f in likely if f.severity in RANK),
                            default=4)
                severity, category = RANK[max(worst, 2)], "Potentially applicable"
            else:
                severity, category = "LOW" if kev else "INFORMATIONAL", "Version match only"
            counts_ = ", ".join(f"{n} {c.lower()}" for c in CATEGORIES
                                if (n := sum(f.category == c for f in hits)))
            found.append(Finding(
                severity, "SUSPECTED", f"{len(hits)} CVE(s) need review for the advertised version",
                f"{counts_}; {kev} in CISA KEV. Highest: "
                f"{', '.join(f.title for f in (likely or hits)[:4])}.",
                "Check installed package or firmware versions against the vendor's advisories.",
                where, category, "banner, NVD ranges and applicability rules",
                "Unknown until verified on the device."))
        m.limitations.append("Only observable issues are assessed. Outdated firmware and "
                             "network segmentation are not evaluated.")

    def privacy(m):
        ports = next((d.ports for d in devices if d.ip == gw), [])
        upnp = any("UPnP" in f.source for f in router.facts)
        private.extend(f for f in checks.assess(info.dns_servers, None, ports, upnp)
                       if "web interface" not in f.title)
        found.extend(private)
        m.tables["Privacy assessment"] = [["Severity", "Finding", "Evidence", "Remediation"]] + [
            [f.severity, f.title, f.evidence, f.remedy] for f in private]
        m.limitations.append("DNS encryption, traffic content and telemetry are not inspected.")

    def topology(m):
        types.update({d.ip: classify.classify(d, found_services, heard.get(d.ip, []), gw, own)
                      for d in devices})
        for a in aps:
            if a["ip"] not in (gw, own):
                types[a["ip"]] = (a["role"], a["level"], a["evidence"])
        nodes, edges = graph.build(devices, gw, own, {ip: t[0] for ip, t in types.items()})
        links.extend(edges)
        graph.write(folder / f"audit-{stamp}-topology", nodes, edges)
        pictures.insert(0, ("Network topology (logical)", graph.drawing(nodes, edges)))
        m.tables["Topology links"] = [["From", "To", "Confidence", "Evidence"]] + [
            [x["a"], x["b"], x["confidence"], x["evidence"]] for x in edges]

    changes, seen, device_rows = [], [], []

    def history(m):
        new, rows = store.record(subnet, {d.mac or d.ip: d.ip for d in devices},
                                 [f.title for f in found])
        changes.extend(c for c in new if c.startswith(("New finding", "No longer reported")))
        seen.extend(rows)
        device_rows.extend(db.device_changes(
            subnet, {d.ip: d.mac for d in devices}, store.DEFAULT))
        changes.extend(db.save(subnet, {
            "device": {d.mac or d.ip: asdict(d) for d in devices},
            "service": {f"{s.host}:{s.port}": asdict(s)
                        for s in found_services if s.state == "open"},
            "router": {f"{f.name} ({f.source})": {"value": f.value} for f in router.facts
                       if "lease" not in f.name.lower() and f.name != "Uptime"},
            "interface": {i.name: asdict(i) for i in info.interfaces},
            "finding": {f"{f.title} [{f.device}]": asdict(f) for f in found},
            "vulnerability": {f"{f.title} [{f.device}]": asdict(f) for f in matches},
            "wifi": {p.bssid: p.row() for p in points},
            "config": {f"access point {a['ip']}": a for a in aps},
            "wifi_measurement": {f"{r['survey']} {r['time']} {r['x']},{r['y']} {r['bssid']}": r
                                 for r in survey.measurements()},
            "link": {f"{x['a']} - {x['b']}": x for x in links},
        }, store.DEFAULT))
        m.tables["Device changes"] = [["Status", "Device", "Detail"]] + device_rows
        m.tables["Historical comparison"] = [["Other changes since the previous audit"]] + [
            [c] for c in changes]
        m.limitations.append("A device that was not observed may be asleep, filtered or "
                             "slow to answer; it is not proof that it left the network.")
        m.tables["Device history (UTC)"] = [["MAC or IP", "Last IP", "First seen",
                                             "Last seen"]] + [list(r) for r in seen]

    session.run("LAN configuration", "ip, resolv.conf", lan)
    session.run("Device discovery", "ping, neighbour table, reverse DNS", discovery)
    session.run("mDNS", "avahi-browse", announced("mDNS", announce.mdns))
    session.run("SSDP", "UDP multicast", announced("SSDP", lambda: announce.ssdp(own)))
    session.run("TCP services", "TCP connect, banners", service_scan)
    session.run("Router identification", "DHCP, OUI, web, UPnP", identification)
    session.run("TLS certificates", "TLS handshake", certificate_scan)
    session.run("Web interfaces", "unauthenticated HTTP/HTTPS GET", web)
    session.run("Wireless discovery", "NetworkManager, iw", wifi)
    session.run("Infrastructure identification", "UPnP, web, TLS, names, OUI, BSSID", infra)
    session.run("Channel analysis", "scan results", channels)
    session.run("WAN assessment", "UPnP, DNS" + (", ipify, tracepath" if external else ""),
                wan_check)
    session.run("Wi-Fi heatmap", "stored surveys", heatmaps)
    session.run("Vulnerability intelligence",
                "NVD, CISA KEV" + ("" if online else " (offline cache)"), vulnerability)
    session.run("Security assessment", "rules over observed evidence", security)
    session.run("Privacy assessment", "rules over observed evidence", privacy)
    found.sort(key=lambda f: RANK.index(f.severity) if f.severity in RANK else 4)
    session.run("Topology map", "default route, subnet membership", topology)
    session.run("History", "local SQLite", history)
    status("Writing report")

    def table(name):
        return next((m.tables[name] for m in session.modules if name in m.tables), None)

    def module(title):
        return next(m for m in session.modules if m.title == title)

    def why(title):
        m = module(title)
        return f"{title} {m.label}".rstrip(".") + "."

    facts = [["Item", "Value", "Confidence", "Source"]] + [
        [f.name, f.value, f.confidence, f.source] for f in router.facts]

    def only(wanted):
        return [facts[0]] + [r for r in facts[1:] if wanted(r[0])]

    counts = ", ".join(f"{sum(f.severity == r for f in found)} {r.lower()}" for r in RANK)
    incomplete = [m.title for m in session.modules if m.status != "completed"]
    cve_counts = ", ".join(
        f"{n} {c.lower()}" for c in CATEGORIES
        if (n := len({f.title for f in matches if f.category == c})))
    summary = (f"Subnet {subnet}: {len(devices)} device(s) observed, "
               f"{sum(s.state == 'open' for s in found_services)} open TCP service(s), "
               f"{len(found)} security and privacy finding(s) ({counts}). "
               + (f"Separately, {len({f.title for f in matches})} unique CVE(s) were reviewed: "
                  f"{cve_counts}. " if matches else "")
               + (f"Not fully collected: {', '.join(incomplete)}. " if incomplete else "")
               + "No findings would not mean the network is secure.")
    actions = [["Severity", "Action", "Device"]]
    for f in found:
        row = [f.severity, f.remedy, f.device]
        if f.severity in RANK[:4] and row not in actions:
            actions.append(row)

    sections: dict = {}
    reasons: dict = {}

    def add(title, rows, reason=""):
        sections[title] = rows or [["Result"]]
        reasons[title] = reason

    def take(title, owner):
        add(title, table(title), why(owner))

    add("Module status", [["Module", "Status"]] + [[m.title, m.label] for m in session.modules])
    gateway_device = next((d for d in devices if d.ip == gw), None)

    def fact(*names):
        return next((f for n in names for f in router.facts if f.name == n), None)

    def known(d):
        upnp = dict(descriptions.get(d.ip, {}))
        if d.ip == gw:  # the gateway may only have answered the unicast query
            for key, name in (("manufacturer", "Manufacturer"), ("modelName", "Model"),
                              ("modelNumber", "Model number"),
                              ("modelDescription", "Description")):
                if value := fact(name):
                    upnp.setdefault(key, value.value)
        titles = [p.title for p in router.pages] if d.ip == gw else []
        titles += [text.split(" BaseHTTP")[0] for source, text in texts.get(d.ip, [])
                   if source == "web page"]
        subject = next((c["Subject"] for c in certificates
                        if c["Endpoint"].rsplit(":", 1)[0] == d.ip), "")
        role = next(((f"{a['role']} ({a['level']})", a["evidence"]) for a in aps
                     if a["ip"] == d.ip), None)
        names = {hardware.MODEL: "Model", hardware.HARDWARE: "Hardware revision",
                 hardware.FIRMWARE: "Firmware"}
        stated = []
        if d.ip == gw:  # your own entries first, then what the router says
            for f in sorted(router.facts, key=lambda f: f.source != "declared by you"):
                if f.name in names:
                    basis = ("Declared by you" if f.source == "declared by you" else
                             "Inference" if f.source.startswith("inferred") else
                             "Protocol-reported")
                    stated.append((names[f.name], f.value, basis, f.source))
        stated += [(names[n], v, "Protocol-reported", f"web page {page.url}")
                   for page in pages.get(d.ip, []) for n, v in page.details if n in names]
        return identification_.attributes(d, upnp, titles, subject, role, stated)

    identified = [["Device", "Attribute", "Value", "Basis", "Evidence"]]
    for d in devices:
        rows_ = known(d)
        if any(r[0] != "MAC vendor" and r[1] != "unavailable" for r in rows_):
            identified += [[d.ip, *r] for r in rows_]
    hostname = getattr(gateway_device, "name", "")
    identity = [["Attribute", "Value", "Basis", "Evidence"],
                ["Gateway IPv4", gw or "unavailable",
                 "Direct observation" if gw else "Unavailable information", "routing table"],
                ["Gateway IPv6", " ".join(g.address for g in info.gateways if ":" in g.address)
                 or "none seen", "Direct observation", "routing table"],
                ["Hostname", hostname or "unavailable",
                 "Protocol-reported" if hostname else "Unavailable information", "reverse DNS"]]
    mac = fact("Gateway MAC")
    identity.append(["MAC address", mac.value if mac else "unavailable",
                     "Direct observation" if mac else "Unavailable information",
                     "neighbour table"])
    stand_in = gateway_device or scan.Device(gw or "", vendor="")
    identity += known(stand_in)
    uptime = fact("WAN connection uptime (seconds)")
    identity.append(["WAN connection uptime", uptime.value if uptime else "unavailable",
                     "Protocol-reported" if uptime else "Unavailable information",
                     "UPnP IGD"])
    add("Router identification summary", identity)
    add("Device identification", identified, "No device exposed identifying details.")
    add("Router intelligence", facts, why("Router identification"))
    take("Router web responses", "Router identification")
    take("Web interface metadata", "Web interfaces")
    take("WAN assessment", "WAN assessment")
    add("DHCP information", only(lambda n: n.startswith("DHCP")),
        "No DHCP lease details were available on this computer.")
    for title in ("Network interfaces", "Routing tables", "DNS configuration"):
        take(title, "LAN configuration")
    history_rows = {r[0]: r for r in seen}
    inventory = [["Address / MAC / maker", "Name", "Type (confidence) and evidence", "OS",
                  "Seen by", "First / last seen"]]
    for d in devices:
        kind, confidence, evidence = types.get(d.ip, ("unknown", "UNKNOWN", "not classified"))
        row = history_rows.get(d.mac or d.ip)
        inventory.append([
            f"{' '.join(dict.fromkeys([d.ip, *d.ipv6]))} {d.mac} {d.vendor}", d.name,
            f"{kind} ({confidence}): {evidence}", classify.os_hint(d.ip, found_services),
            d.method, f"{row[2]} / {row[3]}" if row else "not recorded"])
    add("Device inventory", inventory, why("Device discovery"))
    take("mDNS announcements", "mDNS")
    take("SSDP announcements", "SSDP")
    take("TCP port states", "TCP services")
    take("Service identification", "TCP services")
    add("Topology links", table("Topology links"), "No default gateway on this network, so no links were drawn.")
    take("Access points, repeaters and mesh", "Infrastructure identification")
    take("UPnP device descriptions", "Infrastructure identification")
    for title in ("Wireless access points", "Potential repeaters and mesh (shared SSIDs)"):
        take(title, "Wireless discovery")
    take("Channel analysis", "Channel analysis")
    take("Wi-Fi survey summary", "Wi-Fi heatmap")
    for name, rows in summaries.items():
        add(f"Survey details: {name}", rows)
    take("HTTPS and TLS certificates", "TLS certificates")
    take("Vulnerability intelligence", "Vulnerability intelligence")
    take("CVE applicability and evidence", "Vulnerability intelligence")
    take("CVEs ruled out", "Vulnerability intelligence")
    def basis(f):
        if f.category in CATEGORIES:
            return "Unverified match"
        if f.method == "router self-report":
            return "Protocol-reported"
        if f.confidence == "CONFIRMED":
            return "Confirmed finding"
        return "Inference from direct observation"

    add("Evidence classes", [["Class", "Meaning", "Count in this report"]] + [
        ["Direct observation", "read from this computer or a connection it made",
         f"{len(devices)} devices, {sum(s.state == 'open' for s in found_services)} services"],
        ["Protocol-reported", "what a device says about itself (UPnP, mDNS, DNS)",
         f"{len(descriptions)} UPnP descriptions"],
        ["Inference", "concluded from evidence; may be wrong",
         f"{sum(basis(f).startswith('Inference') for f in found)} findings"],
        ["Unverified match", "version-based CVE leads",
         f"{sum(basis(f) == 'Unverified match' for f in found)} findings, "
         f"{len({f.title for f in matches})} CVEs"],
        ["Confirmed finding", "directly verified condition",
         f"{sum(basis(f) == 'Confirmed finding' for f in found)} findings"],
        ["Unavailable information", "could not be collected", "see Limitations"]])
    add("Security findings", [["Severity", "Finding", "Basis, category, confidence",
                               "Evidence and impact", "Remediation and references"]] + [
        [f.severity, f.title + (f" [{f.device}]" if f.device else ""), f"{basis(f)}; {f.category}; {f.confidence}",
         f"{f.evidence} Method: {f.method or 'observation'}. {f.impact}",
         " ".join([f.remedy, *f.references])] for f in found],
        "No issue matched the implemented checks. This is not proof of security.")
    add("Privacy assessment", table("Privacy assessment"),
        "No issue matched the implemented privacy checks. This is not proof of privacy.")
    take("Device changes", "History")
    add("Historical comparison", table("Historical comparison"),
        "No tracked change, or no earlier audit of this network to compare with.")
    take("Device history (UTC)", "History")
    add("Remediation recommendations", actions, "No action derived from the findings.")
    add("Limitations and failed operations", [["Module", "Note"]] + [
        [m.title, note] for m in session.modules
        for note in ([m.label] if m.status != "completed" else []) + m.errors + m.limitations])

    add("Module evidence", [["Module", "Started / finished", "Source", "Errors and limitations"]]
        + [[m.title, f"{m.started} / {m.finished}", m.source,
            " | ".join(m.errors + m.limitations) or "none recorded"] for m in session.modules])
    sections = {t: sections[t] for t in LEADING} | sections
    path = folder / f"audit-{stamp}.pdf"
    charts = {"Findings by severity": [(r.title(), sum(f.severity == r for f in found))
                                       for r in RANK],
              "Devices by type": [(k, sum(t[0] == k for t in types.values()))
                                  for k in sorted({t[0] for t in types.values()})]}
    for band in ("2.4 GHz", "5 GHz", "6 GHz"):
        used = sorted({p.channel for p in points if p.band == band})
        if used:
            charts[f"Access points per channel, {band}"] = [
                (f"channel {c}", sum(p.band == band and p.channel == c for p in points))
                for c in used]
    pdf.write(path, sections, summary, pictures, reasons, charts)
    export.write(path, sections, summary)
    return path, summary, found
