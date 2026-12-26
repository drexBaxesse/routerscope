"""User settings stored as JSON."""
import ipaddress
import json
from pathlib import Path

PATH = Path.home() / ".config/routerscope/settings.json"
DEFAULTS = {"router_cpe": "", "weak_dbm": "-70", "tls_ports": "443,8443",
            "known_aps": "", "router_model": "", "router_hardware": "",
            "router_firmware": "", "router_mac": ""}


def load() -> dict[str, str]:
    try:
        return {**DEFAULTS, **json.loads(PATH.read_text())}
    except FileNotFoundError:
        return dict(DEFAULTS)


def save(key: str, value: str) -> None:
    if key not in DEFAULTS:
        raise ValueError(f"unknown setting; choose from {', '.join(DEFAULTS)}")
    if key == "weak_dbm":
        int(value)
    if key == "tls_ports" and not all(0 < int(p) < 65536 for p in value.split(",")):
        raise ValueError("ports must be 1-65535")
    if key == "known_aps":
        for address in filter(None, value.split(",")):
            ipaddress.ip_address(address)
    data = load() | {key: value}
    if key in ("router_model", "router_hardware", "router_firmware"):
        data["router_mac"] = ""  # re-bound by the router command
    PATH.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    PATH.write_text(json.dumps(data))
