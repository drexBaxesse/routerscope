"""Relationships between MAC addresses. None of them proves a connection."""


def relation(first: str, second: str) -> str:
    """'identical', 'adjacent', 'same vendor prefix' or ''.

    'adjacent': same first five octets (ignoring the locally administered bit,
    which access points set on extra radios) and a last octet within 8.
    """
    try:
        a = [int(x, 16) for x in first.split(":")]
        b = [int(x, 16) for x in second.split(":")]
    except ValueError:
        return ""
    if len(a) != 6 or len(b) != 6:
        return ""
    if a == b:
        return "identical"
    if a[0] & ~2 == b[0] & ~2 and a[1:5] == b[1:5] and abs(a[5] - b[5]) <= 8:
        return "adjacent"
    # a locally administered address carries no vendor prefix
    return "same vendor prefix" if a[:3] == b[:3] and not a[0] & 2 else ""
