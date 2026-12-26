"""JSON and HTML copies of a report."""
import html
import json
import os
from pathlib import Path

from routerscope.reporting.pdf import SEVERITY

STYLE = """
:root{--bg:#fff;--fg:#1c232b;--line:#d4dae1;--head:#eef2f6;color-scheme:light}
@media(prefers-color-scheme:dark){:root{--bg:#14181d;--fg:#e3e8ee;--line:#333c46;
--head:#1f262e;color-scheme:dark}}
body{font:14px/1.45 system-ui,sans-serif;margin:0 auto;max-width:1200px;padding:1.5em;
background:var(--bg);color:var(--fg)}
input{width:100%;box-sizing:border-box;padding:.6em;margin:1em 0;font:inherit}
nav a{display:inline-block;margin:0 1em .3em 0;color:inherit}
details{border-top:1px solid var(--line);padding:.6em 0}
summary{cursor:pointer;font-weight:600;font-size:1.1em}
.scroll{overflow-x:auto}table{border-collapse:collapse;width:100%;margin-top:.6em}
th,td{border:1px solid var(--line);padding:5px 7px;text-align:left;vertical-align:top;
overflow-wrap:anywhere}th{background:var(--head)}
td.sev{color:#111;font-weight:600}
"""
SCRIPT = """
const q=document.getElementById('q');
q.oninput=()=>{const t=q.value.toLowerCase();
for(const d of document.querySelectorAll('details')){let hits=0;
for(const r of d.querySelectorAll('tbody tr')){
const show=r.textContent.toLowerCase().includes(t);r.hidden=!show;hits+=show}
d.hidden=t!==''&&!hits;if(t&&hits)d.open=true}};
for(const a of document.querySelectorAll('nav a'))
a.onclick=()=>{document.querySelector(a.getAttribute('href')).open=true};
"""
OPEN = ("Remediation recommendations", "Security findings", "Privacy assessment")


def _cell(value: object) -> str:
    text = str(value)
    colour = SEVERITY.get(text)
    style = f' class="sev" style="background:{colour}"' if colour else ""
    return f"<td{style}>{html.escape(text)}</td>"


def _section(number: int, title: str, rows: list) -> str:
    if len(rows) < 2:
        inner = "<p>Nothing recorded.</p>"
    else:
        head = "".join(f"<th>{html.escape(str(v))}</th>" for v in rows[0])
        body = "".join("<tr>" + "".join(map(_cell, row)) + "</tr>" for row in rows[1:])
        inner = (f'<div class="scroll"><table><thead><tr>{head}</tr></thead>'
                 f"<tbody>{body}</tbody></table></div>")
    state = " open" if title in OPEN else ""
    return (f'<details id="s{number}"{state}><summary>{html.escape(title)} '
            f"({max(len(rows) - 1, 0)})</summary>{inner}</details>")


def page(sections: dict, summary: str) -> str:
    links = "".join(f'<a href="#s{n}">{html.escape(t)}</a>'
                    for n, t in enumerate(sections))
    body = "".join(_section(n, t, rows) for n, (t, rows) in enumerate(sections.items()))
    return ('<!doctype html><html lang="en"><meta charset="utf-8">'
            '<meta name="viewport" content="width=device-width,initial-scale=1">'
            f"<title>RouterScope</title><style>{STYLE}</style>"
            f"<h1>RouterScope Network Audit</h1><p>{html.escape(summary)}</p>"
            '<input id="q" type="search" placeholder="Filter: IP, MAC, CVE, port...">'
            f"<nav>{links}</nav>{body}<script>{SCRIPT}</script></html>")


def write(pdf_path: Path, sections: dict, summary: str) -> None:
    for suffix, text in ((".html", page(sections, summary)),
                         (".json", json.dumps({"summary": summary, "sections": sections},
                                              indent=2))):
        target = pdf_path.with_suffix(suffix)
        flags = os.O_CREAT | os.O_TRUNC | os.O_WRONLY
        with open(os.open(target, flags, 0o600), "w", encoding="utf-8") as handle:
            handle.write(text)
