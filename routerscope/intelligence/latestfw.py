"""Look up a model's LATEST PUBLISHED firmware from the vendor's own support site.

This is never the installed version: only the router itself (after login) can
say what is actually flashed. Credential-free, read-only HTTPS GETs; no scraping
of search engines, since that is unreliable and against most engines' terms.
Covers vendors that publish a per-model support page. Carrier-supplied gateways
(the common case for ISP-issued ONTs/routers, e.g. many ZTE/Huawei models) are
usually never listed publicly by the chipset/ODM vendor, so expect "not found"
there; that is the router, not a gap in this lookup.
"""
import re
import urllib.parse
import urllib.request

TIMEOUT = 8
_VERSION = re.compile(
    r"(?i)(?:latest\s+)?firmware(?:\s+version)?\s*[:\-]?\s*(V?\d[\w.]{2,20})")


def _get(url: str) -> str:
    request = urllib.request.Request(url, headers={"User-Agent": "RouterScope/2.6"})
    with urllib.request.urlopen(request, timeout=TIMEOUT) as response:
        return response.read(2_000_000).decode("utf-8", "replace")


def tplink(model: str) -> str | None:
    """TP-Link publishes a support page per model, e.g. /support/download/archer-c54/."""
    slug = re.sub(r"[^a-z0-9]+", "-", model.lower()).strip("-")
    try:
        body = _get(f"https://www.tp-link.com/en/support/download/{slug}/")
    except (OSError, ValueError):
        return None
    return m[1] if (m := _VERSION.search(body)) else None


VENDORS = {"tp-link": tplink, "tplink": tplink}


def latest_published(vendor: str, model: str) -> tuple[str, str] | None:
    """Return (version, vendor support page checked) or None if unknown/unpublished."""
    lookup = VENDORS.get(re.sub(r"[^a-z]", "", vendor.lower()))
    if not lookup or not model:
        return None
    version = lookup(model)
    return (version, lookup.__name__) if version else None
