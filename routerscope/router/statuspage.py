"""Read model, hardware and firmware from a status page the user saved or copied.

RouterScope never logs in: you do that in your browser."""
import re
from html.parser import HTMLParser

LABELS = {
    "router_model": r"(?:device |product )?model(?: name| number)?|device type|product name|mod[eè]le",
    "router_hardware": r"hardware (?:version|revision)|version (?:du )?mat[eé]riel(?:le)?",
    "router_firmware": r"(?:software|firmware) (?:version|revision)|version (?:du )?(?:logiciel(?:le)?|firmware|micrologiciel)",
}


class _Text(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.parts: list[str] = []
        self.skip = 0

    def handle_starttag(self, tag, attrs):
        self.skip += tag in ("script", "style")
        if tag in ("tr", "td", "th", "div", "p", "br", "li", "label", "span", "dt", "dd"):
            self.parts.append("\n")

    def handle_endtag(self, tag):
        self.skip -= tag in ("script", "style") and self.skip > 0

    def handle_data(self, data):
        if not self.skip:
            self.parts.append(data)


def parse(content: str) -> dict[str, str]:
    """Accepts saved HTML or plain copied text. Returns only what is really there."""
    if re.search(r"<(html|body|table|div)\b", content, re.I):
        parser = _Text()
        parser.feed(content)
        content = "".join(parser.parts)
    lines = [s for s in (x.strip() for x in re.split(r"[\n\t]", content)) if s]
    every = "|".join(LABELS.values())
    found: dict[str, str] = {}
    for n, line in enumerate(lines):
        for key, label in LABELS.items():
            m = re.fullmatch(rf"(?:{label})\s*(?:[:：]\s*(.*)|\s{{2,}}(.*))?", line, re.I)
            if not m or key in found:
                continue
            value = (m[1] or m[2] or "").strip()
            if not value and n + 1 < len(lines):
                value = lines[n + 1]
            if value and len(value) <= 80 and not re.fullmatch(rf"(?:{every})\s*[:：]?", value, re.I):
                found[key] = value
    return found
