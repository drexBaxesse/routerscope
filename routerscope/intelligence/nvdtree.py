"""Recursive, three-valued evaluation of NVD configuration trees.

True: the observed product and every requirement are satisfied.
False: a requirement is not met. None: a requirement cannot be observed.
"""
import re

OS_FAMILIES = {  # OS hint -> NVD product names that could describe that host
    "ubuntu": {"ubuntu_linux", "linux_kernel", "linux"},
    "debian": {"debian_linux", "linux_kernel", "linux"},
    "raspbian": {"debian_linux", "raspbian", "linux_kernel", "linux"},
    "freebsd": {"freebsd"},
    "windows": {"windows"},
}


def version_key(version: str) -> list[tuple[int, int | str]]:
    key = [(1, int(t)) if t.isdigit() else (0, t.lower())
           for t in re.findall(r"\d+|[A-Za-z]+", version)]
    while key and key[-1] == (1, 0):
        key.pop()
    return key


def split_cpe(cpe: str) -> tuple[str, str, str]:
    """Return (product prefix, version, update)."""
    parts = cpe.split(":") + ["*", "*"]
    return ":".join(parts[:5]), parts[5], parts[6]


def in_range(rule: dict, cpe: str) -> bool:
    """Same product and the observed version falls inside the rule."""
    prefix, version, update_part = split_cpe(cpe)
    wanted, exact, exact_update = split_cpe(rule.get("criteria", ""))
    if wanted != prefix or exact == "-":
        return False
    if exact != "*":
        return version_key(exact) == version_key(version) and \
            exact_update in ("*", "-", update_part)
    mine = version_key(version + (update_part if update_part not in ("*", "-") else ""))
    checks = (("versionStartIncluding", lambda b: mine >= b),
              ("versionStartExcluding", lambda b: mine > b),
              ("versionEndIncluding", lambda b: mine <= b),
              ("versionEndExcluding", lambda b: mine < b))
    return all(test(version_key(rule[name])) for name, test in checks if name in rule)


def affects(rule: dict, cpe: str) -> bool:
    return bool(rule.get("vulnerable")) and in_range(rule, cpe)


def _platform(rule: dict, os_name: str) -> bool | None:
    """A CPE for something other than the observed product."""
    parts = rule.get("criteria", "").split(":") + ["*"] * 6
    family = OS_FAMILIES.get(os_name.lower())
    if parts[2] != "o" or not family:
        return None  # hardware, another application, or host OS unknown
    if not any(parts[4] == name or parts[4].startswith(f"{name}_") for name in family):
        return False
    bounded = any(k.startswith("version") for k in rule)
    return True if parts[5] in ("*", "-") and not bounded else None


def combine(values: list[bool | None], operator: str) -> bool | None:
    if not values:
        return None
    decisive = operator != "AND"  # True settles OR; False settles AND
    if decisive in values:
        return decisive
    return None if None in values else not decisive


def evaluate(node: dict, cpe: str, os_name: str) -> bool | None:
    """A configuration or node: child 'nodes'/'children' and 'cpeMatch' entries."""
    values = [evaluate(child, cpe, os_name)
              for child in [*node.get("nodes", []), *node.get("children", [])]]
    prefix = split_cpe(cpe)[0]
    for rule in node.get("cpeMatch", []):
        same = split_cpe(rule.get("criteria", ""))[0] == prefix
        values.append(in_range(rule, cpe) if same else _platform(rule, os_name))
    value = combine(values, node.get("operator") or "OR")
    return (None if value is None else not value) if node.get("negate") else value


def involves(node: dict, cpe: str, negated: bool = False) -> bool:
    """Is our version listed as vulnerable anywhere outside a negation?"""
    negated ^= bool(node.get("negate"))
    return (not negated and any(affects(r, cpe) for r in node.get("cpeMatch", []))) or any(
        involves(child, cpe, negated)
        for child in [*node.get("nodes", []), *node.get("children", [])])


def applicability(item: dict, cpe: str, os_name: str = "") -> str:
    """'affected', 'conditional', 'excluded' (a requirement fails) or ''."""
    values = [evaluate(c, cpe, os_name) for c in item.get("configurations", [])
              if involves(c, cpe)]
    if not values:
        return ""
    return {True: "affected", None: "conditional", False: "excluded"}[combine(values, "OR")]
