# RouterScope: Project State

## Project rules (carry into new chats)
- Linux router recon, topology, security and privacy auditing for networks the user owns or may assess. GPL-3.0-or-later.
- Python 3.13+, Typer, Rich; later HTTPX, SQLite, Jinja2, Cytoscape.js. Offline-first, no accounts or paid APIs.
- No exploitation, credential attacks, auth bypass, automatic config changes or public-IP scanning. Confirm before active scans. Never run the whole app as root.
- Never fabricate results. Severity: CRITICAL/HIGH/MEDIUM/LOW/INFORMATIONAL. Confidence: CONFIRMED/HIGH CONFIDENCE/SUSPECTED/UNKNOWN. Links: CONFIRMED/INFERRED/UNKNOWN.
- Findings carry ID, title, category, severity, description, evidence, impact, confidence, remediation, references.
- Workflow: regular chat; user saves files and runs commands; complete files with paths, small batches; next milestone only after approval. Nothing published without approval.
- Menu: 1 Full audit + PDF, 2 Router identification, 3 Devices, 4 Topology/Wi-Fi mapper, 5 Security, 6 Vulnerabilities, 7 Privacy, 8 Recon, 9 History, 10 Settings, 0 Exit.
- Real, evidence-based router information is the priority. HTTP checks need explicit confirmation. Unfinished items are labelled as such.

## Architecture
cli -> (discovery, later analysis/reporting) -> core models; utils runs commands.
Planned packages: router, wifi, devices, topology, security, privacy, intelligence, history, reporting, visualization, database.

## Milestones
M1 Foundation (in progress), M2 Devices, M3 Topology, M4 Security, M5 Vulnerabilities, M6 Privacy, M7 History/Reports, M8 Finalization.

## M1
- [x] Batch 1: packaging, CLI, network discovery
- [x] Batch 2 (awaiting user test): IPv6 line-break fix, router identification (OUI, DHCP lease, bounded ports, web headers/title, UPnP), new menu
- [ ] Batch 3: install.sh, uninstall.sh, README, LICENSE

## Planned mapping and PDF
- Topology map (M3): Cytoscape.js; nodes with details, zoom, pan, filters, PNG/SVG; evidence-backed links only.
- Wi-Fi heatmap (M3): floor plan, manual positions, real dBm (`iw dev IFACE link`; nmcli gives only percent), SSID/BSSID/channel/frequency, measurement import, interpolate only near measured points, weak areas, export.
- Full audit PDF (M7): all implemented modules, summary, evidence, severity, confidence, remediation, limitations, timestamps, embedded topology; say so when there is no heatmap. Candidates: Jinja2 + WeasyPrint; static graph layout (e.g. Graphviz).

## Files
pyproject.toml, .gitignore, PROJECT_STATE.md, routerscope/__init__.py,
routerscope/{cli,core,discovery,utils,router}/__init__.py, routerscope/cli/app.py,
routerscope/core/models.py, routerscope/discovery/network.py, routerscope/utils/command.py,
routerscope/router/{oui,probe,identify}.py, tests/test_network.py, tests/test_router.py

## Dependencies
Runtime: typer, rich. Dev: pytest. System: iproute2; optional nmcli, hwdata (OUI file).

## Test results
- User (Fedora 45 KDE, Python 3.15.3), batch 1: install OK, 5/5 tests, recon, router command and menu work.
- Claude's sandbox, batch 2: 10 tests passed on Python 3.13.18 and 3.15.3. Not yet tested against a real router.

## Decisions
- Scapy (GPL-2.0-only) not used. Review Nmap's NPSL before M2. Python >=3.13.

## Known issues
- Only the first default gateway (IPv4, lowest metric) is identified; IPv6 gateways are not probed.

## Next
User tests batch 2 on Fedora and sends output. No M2 without approval.

## Added requirements
- HTTPS/TLS certificate inventory (chain, SANs, dates, fingerprint, key, TLS version, verification result).
- Confirmation before active probes; explicitly selected private subnet; passive by default.

## Batch 2 audit (Claude's sandbox; user has not yet reported batch 2 results)
Reproduced: is_local() accepts loopback, 0.0.0.0, documentation and benchmarking ranges; multipath default routes are dropped silently; run() does not handle PermissionError.
From code review: unverified HTTPS not marked in results; closed/filtered ports not distinguished; no total deadline on web reads; UPnP self-report rated too high; first gateway only; thin tests for active checks, UPnP exchange and the confirm prompt.

## Proposed (awaiting approval)
- Next: M1 batch 3 fixes the audit items and adds core evidence/result models. Batch 4: installer, uninstaller, README, LICENSE.
- Reordered: M2 devices, M3 services + TLS certificates, M4 topology, M5 Wi-Fi mapper, M6 security + privacy findings, M7 vulnerabilities, M8 history + PDF, M9 finalization.
- Own bounded TCP connect checks instead of Nmap (NPSL licensing concerns).

## Current (user wants implementation, no approval gates)
Built: full audit to PDF (one private subnet: ping + neighbour discovery, TCP ports, router identification, TLS certificates, findings), probe scope restricted to RFC1918/link-local, install.sh, uninstall.sh. New deps: cryptography (Apache-2.0/BSD), reportlab (BSD). Sandbox: 13 tests on Python 3.15.3; not run on the user's network.
Remaining, in order: mDNS/SSDP device discovery + first/last seen (SQLite history); topology map in PDF; privacy assessment; Wi-Fi heatmap; vulnerability matching; settings; HTML/JSON export; README, LICENSE, docs.
Open defects: multipath gateway dropped; PermissionError in run(); no total web-read deadline; closed/filtered not distinguished; UPnP confidence rated too high.

## Latest
User: implement everything, no approval gates, no non-serious questions.
Done: mDNS/SSDP, SQLite history, privacy checks, HTML/JSON export, module status, README, LICENSE, multipath/PermissionError/UPnP-confidence fixes.
Remaining: topology map (PNG/SVG), Wi-Fi heatmap, vulnerability intelligence, settings, router LAN/WAN and IPv6 detail, fuller TLS analysis (hostname/key strength, more ports), UI progress polish, CONTRIBUTING/SECURITY docs, closed vs filtered ports, web-read deadline.

## Topology and Wi-Fi
Added topology/graph.py and wifi/survey.py, integrated in CLI and audit/PDF; 20 sandbox tests. Browser JS and iw on real hardware untested.
Next: intelligence/vulnerabilities.py, then core/settings.py, router LAN/WAN/IPv6, TLS and port states, CLI polish.

## 1.0.0
Settings, NVD/KEV matching, WAN/LAN/IPv6, port states, full 12-item menu. Sandbox tests only.

## 2.2.0
Fixed menu 8 (read a non-existent section). Router model lines in web titles count as AP evidence; parallel reverse DNS; cached OUI lookup; NVD data reused for 24 h; CVEs ordered by KEV then CVSS with ruled-out ones summarised; findings first in reports; new HTML report; doctor and --version. Sandbox tests only; not run on the user's network.

## 2.1.1
Review fixes: recursive NVD trees (intelligence/nvdtree.py), 'Patched locally' (local RPM of the same version only), TLS verdict bound to the certificate, MAC relationships (utils/mac.py).

## 2.1.0
Accuracy work after a real 28-page report: CVE applicability categories, identity attributes (discovery/identity.py), AP roles, legacy TLS collection, device history states, consistent counts. 53 sandbox tests. Not yet checked against the user's real devices.

## 2.0.0
Credential-free: SSH/SNMP removed. Local CVE version-range check, wired-side AP identification, IGD status, opt-in public IP check, channel analysis, survey summary, ap-add. 47 sandbox tests.
Not tested: real router, access point, Wi-Fi adapter, live NVD/ipify, browser survey page.
Open: DHCPv6, IPv6 service scans, UDP checks, passive packet observation, manufacturer advisory feeds, router hardware/firmware beyond UPnP, outdated-firmware and segmentation checks.

## 1.2.0
Master audit (core/results.py), guided Wi-Fi survey (wifi/web.py, wifi/survey.py), PDF contents/bookmarks/charts. 43 sandbox tests. Survey page not yet tried in a real browser; no real Wi-Fi hardware test.

## 1.1.0 (no per-batch approval: continue until the full brief is done)
Added: discovery/services.py (port states, banners), devices/classify.py, router/adapters.py (SNMP v2c, SSH/OpenWrt), wifi/scan.py, database/db.py (migrations), security/assess.py, paged NVD matching with categories, wan-check, wireless-scan, wifi-plan, IPv6-only neighbours.
Tested in Claude's sandbox: unit tests plus one real audit on a temporary private interface. Not tested on real router, SNMP agent, SSH router, Wi-Fi adapter or live NVD.
Open: router web-admin and vendor adapters (needs the router model), SNMPv3, IPv6 service scans, DHCPv6, manufacturer advisory feeds, outdated-firmware check, segmentation checks, mesh identification, multi-AP overlay in one report, offline history browser/compare command, per-module logging, UDP checks.

## 2.3.0
Hardware/firmware recognition (router/hardware.py): UPnP fields, labelled versions on web pages, platform names, Server/SSH components, declared router_model/hardware/firmware settings, conflicts reported. 75 tests pass on Python 3.13 in Claude's sandbox. Not tried on a real router.
Open: mDNS TXT records, pages that load versions by script after opening, using recognised firmware for CVE matching automatically.

## 2.3.1
User reported "unavailable" results (output not yet shared). Added: browser-style redirect following, login-page script reading (static same-device files only), model from scripts/titles, multicast UPnP fallback, manual entry prompt bound to the router MAC. Sandbox tests only.

## 2.3.2
From the user's real audit (2026-12-25): ZTE F680 gateway gives model only (page title); TP-Link Archer C54 AP gives model and revision by UPnP; no firmware from either. Fixed: HTTPS pages on legacy-renegotiation devices can be read, http-to-https stub redirects followed, title-inferred model no longer labelled Protocol-reported. Sandbox tests only.
