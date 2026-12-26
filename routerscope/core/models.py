"""Data models shared between discovery and presentation."""
from dataclasses import dataclass, field


@dataclass(frozen=True)
class Interface:
    name: str
    state: str
    mac: str | None
    ipv4: tuple[str, ...]  # CIDR notation
    ipv6: tuple[str, ...]


@dataclass(frozen=True)
class Route:
    destination: str
    gateway: str | None
    interface: str
    metric: int
    family: int


@dataclass(frozen=True)
class Gateway:
    address: str
    interface: str
    mac: str | None  # None means not observed


@dataclass(frozen=True)
class WifiLink:
    interface: str
    ssid: str
    channel: str
    frequency: str


@dataclass
class NetworkInfo:
    interfaces: list[Interface] = field(default_factory=list)
    routes: list[Route] = field(default_factory=list)
    gateways: list[Gateway] = field(default_factory=list)
    dns_servers: list[str] = field(default_factory=list)
    wifi: list[WifiLink] = field(default_factory=list)
    limitations: list[str] = field(default_factory=list)


@dataclass(frozen=True)
class Finding:
    severity: str    # CRITICAL, HIGH, MEDIUM, LOW, INFORMATIONAL
    confidence: str  # CONFIRMED, HIGH CONFIDENCE, SUSPECTED, UNKNOWN
    title: str
    evidence: str
    remedy: str
    device: str = ""
    category: str = "Configuration weakness"
    method: str = ""
    impact: str = ""
    references: tuple[str, ...] = ()
    score: float = 0.0  # CVSS, used for ordering CVE leads


@dataclass(frozen=True)
class Service:
    host: str
    port: int
    state: str  # open, closed, filtered, unreachable
    name: str = ""
    product: str = ""
    version: str = ""
    evidence: str = ""
