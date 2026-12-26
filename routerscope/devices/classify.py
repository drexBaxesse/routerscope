"""Device type and OS hints, only from observed evidence."""


def classify(device, services, announcements, gateway: str | None,
             own: str) -> tuple[str, str, str]:
    """Return (type, confidence, evidence)."""
    ports = {s.port for s in services if s.host == device.ip and s.state == "open"}
    text = " ".join(announcements).lower()
    if device.ip == gateway:
        return "router / gateway", "CONFIRMED", "default route"
    if device.ip == own:
        return "this computer", "CONFIRMED", "local interface address"
    for kind, confidence, words, hints in (
        ("printer", "HIGH CONFIDENCE", ("_ipp.", "_printer.", "_pdl-datastream."), {515, 9100}),
        ("media / TV device", "HIGH CONFIDENCE",
         ("_googlecast.", "_airplay.", "mediarenderer"), set()),
        ("camera or video device", "SUSPECTED", ("_rtsp.",), {554}),
        ("file server or computer", "SUSPECTED", ("_smb.", "_workstation."), {445, 3389, 5900}),
    ):
        matched = [w for w in words if w in text] + [f"TCP {p}" for p in sorted(ports & hints)]
        if matched:
            return kind, confidence, ", ".join(matched)
    return "unknown", "UNKNOWN", "no identifying evidence"


def os_hint(host: str, services) -> str:
    for s in services:
        if s.host == host and s.port == 22:
            for name in ("Ubuntu", "Debian", "Raspbian", "FreeBSD", "Windows"):
                if name.lower() in s.evidence.lower():
                    return f"{name} (SUSPECTED, from SSH banner)"
    return "unknown"
