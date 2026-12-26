"""Keep identity attributes separate, each with its basis and evidence."""
import re

ATTRIBUTES = ("Manufacturer", "MAC vendor", "Model", "Hardware revision", "Firmware",
              "Reported role", "Inferred role")
NOT_MODELS = re.compile(r"^(HTTP|HTML|WPA|WEP|IPV|UTF|ERR)", re.I)


def model_from_title(title: str) -> str:
    """Accept only a title that is nothing but a model code, e.g. 'F680'."""
    words = title.strip().split()
    token = words[-1] if 0 < len(words) <= 2 else ""
    if re.fullmatch(r"[A-Z]{1,4}-?\d{2,5}[A-Z]{0,4}", token) and not NOT_MODELS.match(token):
        return token
    return ""


def attributes(device, upnp: dict, titles: list[str], subject: str,
               role: tuple[str, str] | None = None,
               stated: list[tuple[str, str, str, str]] = ()) -> list[list[str]]:
    """Rows of [attribute, value, basis, evidence]. Never copies MAC vendor
    into manufacturer."""
    found: dict[str, tuple[str, str, str]] = {}

    def put(name, value, basis, evidence):
        if value and name not in found:
            found[name] = (value, basis, evidence)

    # stated: (attribute, value, basis, evidence); the first one for an attribute wins
    for name, value, basis, evidence in stated:
        put(name, value, basis, evidence)
    put("Firmware", upnp.get("firmwareVersion") or upnp.get("softwareVersion"),
        "Protocol-reported", "UPnP description")
    put("Hardware revision", upnp.get("hardwareVersion"), "Protocol-reported",
        "UPnP hardwareVersion")
    put("Manufacturer", upnp.get("manufacturer"), "Protocol-reported", "UPnP description")
    if organisation := re.search(r"(?:^|,)O=([^,]+)", subject or ""):
        put("Manufacturer", organisation[1], "Inference", "TLS certificate organisation")
    put("MAC vendor", device.vendor, "Inference", "OUI of the MAC address (network chip maker)")
    put("Model", upnp.get("modelName"), "Protocol-reported", "UPnP modelName")
    for title in titles:
        put("Model", model_from_title(title), "Inference", f"web page title '{title}'")
    put("Hardware revision", upnp.get("modelNumber"), "Protocol-reported",
        "UPnP modelNumber (vendors often, not always, use it for the revision)")
    put("Reported role", upnp.get("modelDescription") or upnp.get("friendlyName"),
        "Protocol-reported", "UPnP description")
    if role:
        put("Inferred role", role[0], "Inference", role[1])
    missing = ("unavailable", "Unavailable information", "not exposed without a login")
    return [[name, *found.get(name, missing)] for name in ATTRIBUTES]
