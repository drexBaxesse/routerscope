"""Recognise hardware revision, firmware and platform without logging in.

Everything here is what a device (or you) says about itself; nothing is verified.
"""
import html
import re

MODEL = "Model"
HARDWARE = "Hardware revision"
FIRMWARE = "Firmware version"
PLATFORM = "Firmware platform"
SOFTWARE = "Software component"

# A label is required, so stray version numbers (scripts, CSS) are not picked up.
_SEPARATOR = r"[\s_-]*"
_ASSIGN = r"\s*[\"']?\s*[:=]?\s*[\"']?\s*"
LABELLED = (
    (FIRMWARE, re.compile(
        rf"\b(?:firmware|software|fw){_SEPARATOR}(?:version|ver\b\.?|revision){_ASSIGN}"
        r"([Vv]?\d+[._][\w.()-]{0,38})", re.I)),
    (HARDWARE, re.compile(
        rf"\b(?:hardware|hw){_SEPARATOR}(?:version|ver\b\.?|revision|rev\b\.?){_ASSIGN}"
        r"((?:[Vv]\d[\w.]{0,18}|[A-Z]\d\b|\d+\.[\w.]{1,18}))", re.I)),
)
# model names need a quoted script value or an explicit "Model name:" label
MODELS = (
    re.compile(r"\b(?:model_?name|product_?name)[\"']?\s*[:=]\s*[\"']"
               r"((?=[^\"'\n]{0,30}\d)[A-Za-z][\w .+-]{1,30})[\"']", re.I),
    re.compile(r"\b(?:model(?: name| number| no\.?)?|product name)\s*:\s*"
               r"((?=[\w-]*\d)[A-Z][\w-]{2,24})", re.I),
)
PLATFORMS = (
    ("OpenWrt", r"\bOpenWrt\b|\bLuCI\b"),
    ("DD-WRT", r"\bDD-WRT\b"),
    ("FreshTomato / Tomato", r"\b(?:Fresh)?Tomato\b"),
    ("AsusWRT", r"\bAsusWRT\b"),
    ("MikroTik RouterOS", r"\bRouterOS\b"),
    ("pfSense", r"\bpfSense\b"),
    ("OPNsense", r"\bOPNsense\b"),
)
COMPONENTS = re.compile(
    r"\b(Linux|dropbear|OpenSSH|miniupnpd|lighttpd|mini_httpd|uhttpd|boa|GoAhead-Webs|"
    r"RomPager|nginx)[/_ ](\d[\w.]*)", re.I)


# ZTE release strings such as V6.0.10P3N9, often left in scripts without a label.
UNLABELLED_FIRMWARE = re.compile(r"\bV\d+\.\d+\.\d+P\d+[NT]\d+\w*")


def from_page(body: str) -> tuple[tuple[str, str], ...]:
    """Return (name, value) pairs that a web page states about itself."""
    visible = " ".join(html.unescape(re.sub(r"<[^<>]*>", " ", body)).split())
    found: dict[str, str] = {}
    for text in (visible, body):  # body also covers attributes and script variables
        for name, pattern in LABELLED:
            if match := pattern.search(text):
                found.setdefault(name, match[1].rstrip(".-("))
    if match := UNLABELLED_FIRMWARE.search(body):  # only if no labelled value
        found.setdefault(FIRMWARE, match[0])
    for pattern in MODELS:
        if match := pattern.search(visible) or pattern.search(body):
            found.setdefault(MODEL, match[1].strip())
    for name, pattern in PLATFORMS:
        if re.search(pattern, visible):
            found.setdefault(PLATFORM, name)
    return tuple(found.items())


def components(text: str) -> list[str]:
    """Software named in a Server header or SSH banner. Not the firmware version."""
    return list(dict.fromkeys(f"{n} {v.rstrip('.')}" for n, v in COMPONENTS.findall(text)))
