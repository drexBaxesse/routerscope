"""NVD and CISA KEV intelligence with local affected-version verification.

A search result is not a vulnerability: a CVE is reported only when its NVD
affected-configuration data includes the observed version. Even then it is not
proof that the device is exploitable.
"""
import json
import re
import time
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

from routerscope.core.models import Finding
from routerscope.intelligence.applicability import CATEGORIES, assess
from routerscope.intelligence.nvdtree import affects, applicability, split_cpe, version_key

__all__ = ["affects", "applicability", "split_cpe", "version_key", "banner_cpe", "load",
           "update", "match", "installed_fixes"]
from routerscope.utils.command import CommandError, run

NVD = "https://services.nvd.nist.gov/rest/json/cves/2.0?"
KEV = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
CACHE = Path.home() / ".cache/routerscope/vulnerabilities.json"
CPE = re.compile(r"cpe:2\.3:[aho]:[^:*]+:[^:*]+:[^:*-]+(:[^:]+)*$")
BANNER_CPE = {
    "OpenSSH": "a:openbsd:openssh", "Dropbear": "a:dropbear_ssh_project:dropbear_ssh",
    "lighttpd": "a:lighttpd:lighttpd", "nginx": "a:f5:nginx",
    "Apache httpd": "a:apache:http_server", "vsftpd": "a:vsftpd_project:vsftpd",
}
MAX_PAGES = 5
FRESH_SECONDS = 24 * 3600


def banner_cpe(product: str, version: str) -> str | None:
    match = re.match(r"(\d+(?:\.\d+)*)(p\d+)?", version)
    if product not in BANNER_CPE or not match:
        return None
    update_part = f":{match[2]}" if match[2] else ""
    return f"cpe:2.3:{BANNER_CPE[product]}:{match[1]}{update_part}"


def _get(url: str) -> dict:
    request = urllib.request.Request(url, headers={"User-Agent": "RouterScope/2.0"})
    with urllib.request.urlopen(request, timeout=30) as response:
        return json.load(response)


def _parse(cve: dict, exploited: set[str]) -> dict:
    metrics = cve.get("metrics", {})
    severity, score = "INFORMATIONAL", None
    for group in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        if entries := metrics.get(group):
            data = entries[0].get("cvssData", {})
            severity = data.get("baseSeverity") or entries[0].get("baseSeverity") or severity
            score = data.get("baseScore")
            break
    return {
        "id": cve["id"], "severity": severity, "score": score,
        "status": cve.get("vulnStatus", ""), "configurations": cve.get("configurations", []),
        "published": cve.get("published", "")[:10], "exploited": cve["id"] in exploited,
        "text": next((d["value"] for d in cve["descriptions"] if d["lang"] == "en"), ""),
        "advisories": [r["url"] for r in cve.get("references", [])
                       if "Vendor Advisory" in r.get("tags", [])][:3],
    }


def load(path: Path = CACHE) -> dict:
    """Cache keyed by product. Older caches lack version data and are ignored."""
    try:
        return json.loads(path.read_text())["products"]
    except (OSError, ValueError, KeyError):
        return {}


def _fresh(entry: dict | None) -> bool:
    """A complete download from the last day is not requested again."""
    try:
        age = datetime.now(timezone.utc) - datetime.fromisoformat(entry["updated"])
        return bool(entry["complete"]) and 0 <= age.total_seconds() < FRESH_SECONDS
    except (TypeError, KeyError, ValueError):
        return False


def update(cpe: str, path: Path = CACHE) -> int:
    """Online. Sends only vendor and product to NVD; return matching CVE count."""
    if not CPE.match(cpe):
        raise ValueError("need cpe:2.3:o:VENDOR:PRODUCT:VERSION with an exact version")
    product = split_cpe(cpe)[0]
    if _fresh(load(path).get(product)):
        return len(match(cpe, path)[0])
    raw, total = [], 0
    for page in range(MAX_PAGES):
        if page:
            time.sleep(6)  # NVD limit without an API key
        data = _get(NVD + urllib.parse.urlencode(
            {"virtualMatchString": product, "startIndex": len(raw)}))
        total = data["totalResults"]
        raw += data["vulnerabilities"]
        if len(raw) >= total or not data["vulnerabilities"]:
            break
    exploited = {v["cveID"] for v in _get(KEV)["vulnerabilities"]}
    items = {e["cve"]["id"]: _parse(e["cve"], exploited) for e in raw}
    cache = load(path)
    cache[product] = {"total": total, "complete": len(raw) >= total,
                      "items": list(items.values()),
                      "updated": datetime.now(timezone.utc).isoformat(timespec="seconds")}
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    path.write_text(json.dumps({"products": cache}))
    return len(match(cpe, path)[0])


def installed_fixes(product: str, version: str) -> frozenset[str]:
    """CVE IDs in this computer's package changelog (RPM). Only if the installed
    package is the same version the local service advertised."""
    package = {"openssh": "openssh-server", "dropbear_ssh": "dropbear", "nginx": "nginx",
               "lighttpd": "lighttpd", "http_server": "httpd", "vsftpd": "vsftpd"}.get(product)
    if not package:
        return frozenset()
    try:
        installed = run(["rpm", "-q", "--qf", "%{VERSION}", package], timeout=20).strip()
        if version_key(installed) != version_key(version):
            return frozenset()
        text = run(["rpm", "-q", "--changelog", package], timeout=20)
    except CommandError:
        return frozenset()
    return frozenset(re.findall(r"CVE-\d{4}-\d{4,7}", text))


def match(cpe: str, path: Path = CACHE, device: str = "", basis: str = "declared",
          os_name: str = "", fixed: frozenset[str] = frozenset()) -> tuple[list[Finding], str]:
    """Offline. One record per CVE whose version range includes this version,
    each classified, including those found not to apply."""
    data = load(path).get(split_cpe(cpe)[0]) if cpe else None
    if not data:
        return [], f"no matching vulnerability data: {cpe or 'no CPE'} not downloaded"
    product = split_cpe(cpe)[0].split(":")[4]
    source = {"declared": "CPE entered by you", "banner": "version from a service banner"}[basis]
    found = {}
    for i in data["items"]:
        how = applicability(i, cpe, os_name)
        if not how and not i.get("configurations") and i.get("status") in (
                "Received", "Awaiting Analysis", "Undergoing Analysis"):
            how = "unknown"
        if not how or i.get("status") == "Rejected":
            continue
        category, confidence, reason = assess(i, product, how, basis, os_name, fixed)
        found[i["id"]] = Finding(
            i["severity"], confidence, i["id"] + (" (in CISA KEV)" if i["exploited"] else ""),
            f"{reason}. {cpe} ({source}). CVSS {i.get('score') or 'n/a'}, published "
            f"{i.get('published') or 'n/a'}. {i['text'][:300]}",
            "Check the vendor's or distribution's advisory and update.", device, category,
            "NVD version range plus applicability rules",
            "Depends on the build and configuration; not tested.",
            tuple(dict.fromkeys((f"https://nvd.nist.gov/vuln/detail/{i['id']}",
                                 *i.get("advisories", [])))),
            float(i.get("score") or 0))
    counts = ", ".join(f"{n} {c.lower()}" for c in CATEGORIES
                       if (n := sum(f.category == c for f in found.values())))
    status = (f"{len(found)} CVE(s) include this version ({counts or 'none'}), out of "
              f"{data['total']} recorded for the product; data from {data['updated']}")
    if not data.get("complete", True):
        status += " (download truncated: results incomplete)"
    if not found:
        status += ". This does not prove the device is secure"
    return list(found.values()), status
