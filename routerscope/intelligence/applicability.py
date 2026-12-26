"""Decide how far a version-range match actually applies to an observed service.

Text rules read the NVD description and only ever lower or qualify a match.
Nothing here can produce "Confirmed applicable": that needs verification on the
device, which a banner cannot provide.
"""
import re

CATEGORIES = ("Confirmed applicable", "Potentially applicable", "Configuration-dependent",
              "Version match only", "Insufficient evidence", "Patched locally", "Not applicable")
SERVER = r"\bsshd\b|\bssh server\b|\bopenssh server\b|\bserver[- ]side\b|\bin the server\b"
CLIENT = (r"\bin ssh in\b|\bssh\(1\)|\bssh client\b|\bthe client\b|\bclient in openssh\b|"
          r"\bscp\b|\bsftp client\b|\bssh-agent\b|\bssh-add\b|\bssh-keyscan\b|\bssh-keygen\b|"
          r"\bdbclient\b|verifyhostkeydns|proxycommand|proxyjump")
HOSTILE_SERVER = r"\b(malicious|rogue|compromised)( ssh)? servers?\b"
CONDITION = (r"\b(when|if|with)\b[^.]{0,80}\b(enabled|disabled|configured|option|used|set)\b|"
             r"non-default|gssapi|disableforwarding|persourcepenalt|authorizedkeyscommand|"
             r"authorized_keys|forwardagent|agent forwarding")
DISTROS = ("debian", "ubuntu", "red hat", "fedora", "suse", "freebsd", "windows", "macos")


def component(text: str, product: str) -> str:
    """'server', 'client', 'both' or 'unclear'."""
    low = text.lower()
    hostile = bool(re.search(HOSTILE_SERVER, low))
    server = bool(re.search(SERVER, re.sub(HOSTILE_SERVER, "", low)))
    client = hostile or bool(re.search(CLIENT, low))
    if server and client:
        return "both"
    if server:
        return "server"
    if client:
        return "client"
    # lighttpd, nginx and friends are servers; OpenSSH and Dropbear ship both
    return "unclear" if product in ("openssh", "dropbear_ssh") else "server"


def required_platforms(item: dict) -> list[str]:
    """Product names of the non-vulnerable requirements, at any depth."""
    found, queue = set(), list(item.get("configurations", []))
    while queue:
        node = queue.pop()
        queue += [*node.get("nodes", []), *node.get("children", [])]
        found |= {r["criteria"].split(":")[4] for r in node.get("cpeMatch", [])
                  if not r.get("vulnerable") and r.get("criteria", "").count(":") > 4}
    return sorted(found)


def assess(item: dict, product: str, how: str, basis: str, os_name: str,
           fixed: frozenset[str]) -> tuple[str, str, str]:
    """Return (category, confidence, reason).
    how: 'affected', 'conditional', 'excluded' or 'unknown'. fixed: local host only."""
    text, os_low = item.get("text", ""), os_name.lower()
    lower = "UNKNOWN" if not os_name else "SUSPECTED"
    if item["id"] in fixed:
        return ("Patched locally", "HIGH CONFIDENCE",
                "this computer's installed package changelog records a fix")
    if how == "unknown":
        return "Insufficient evidence", "UNKNOWN", "NVD has no affected-version data yet"
    if how == "excluded":
        return ("Not applicable", "SUSPECTED",
                "a platform or component condition in the NVD configuration is not met")
    part = component(text, product)
    if part == "client":
        return ("Not applicable", "SUSPECTED",
                "description concerns client tools, not the listening server; "
                "any installed client was not assessed")
    named = [d for d in DISTROS if re.search(rf"\b(on|in|by|as shipped in|for) {d}\b",
                                             text.lower())]
    if named:
        if os_low and not any(d in os_low for d in named):
            return "Not applicable", "SUSPECTED", f"specific to {', '.join(named)}"
        if not os_low:
            return ("Insufficient evidence", "UNKNOWN",
                    f"specific to {', '.join(named)}; this host's system is unknown")
    if how == "conditional":
        needed = required_platforms(item)
        return ("Configuration-dependent", lower,
                "requires a platform or component that was not observed: "
                f"{', '.join(needed[:4]) or 'see the NVD configuration'}")
    if re.search(CONDITION, text, re.I):
        return ("Configuration-dependent", lower,
                "description names a setting or usage that was not verified")
    if basis == "banner" and os_name:
        return ("Version match only", "SUSPECTED",
                f"{os_name} packages backport fixes, so the advertised version proves little")
    if part == "unclear":
        return ("Version match only", lower,
                "the description does not say whether the server is affected")
    return ("Potentially applicable", lower,
            "server-side and no stated condition; build and patches not verified"
            + ("" if os_name else "; operating system unknown"))
