"""Evidence-labelled logical topology: SVG, interactive HTML and PDF drawing."""
import html
import json
import math
import os
from pathlib import Path

from reportlab.graphics.shapes import Circle, Drawing, Line, String
from reportlab.lib import colors

COLOURS = {"router": "#d9822b", "this computer": "#2b7bd9", "device": "#777777",
           "internet": "#3a9d5d", "access point": "#8a4fbf"}


def build(devices, gateway: str | None, own: str,
          types: dict[str, str] | None = None) -> tuple[list[dict], list[dict]]:
    """Physical paths are not observed, so only logical relations are drawn."""
    nodes = [{"id": d.ip, "label": d.name or d.ip,
              "kind": "router" if d.ip == gateway else
              "this computer" if d.ip == own else
              "access point" if (types or {}).get(d.ip, "").lower().startswith(
                  ("access point", "repeater", "mesh", "wireless bridge")) else "device",
              "detail": f"{(types or {}).get(d.ip, '')} | {d.ip} {d.mac} {d.vendor} "
                        f"| seen by {d.method} | TCP {d.ports}"}
             for d in devices]
    links = []
    if gateway:
        if gateway not in {n["id"] for n in nodes}:
            nodes.append({"id": gateway, "label": gateway, "kind": "router",
                          "detail": "default gateway"})
        nodes.append({"id": "internet", "label": "Internet", "kind": "internet",
                      "detail": "reachability not tested"})
        links.append({"a": gateway, "b": "internet", "confidence": "INFERRED",
                      "evidence": "default route; upstream path not traced"})
        links += [{"a": n["id"], "b": gateway,
                   "confidence": "CONFIRMED" if n["id"] == own else "INFERRED",
                   "evidence": "this computer's default route" if n["id"] == own
                   else "same subnet; physical path unknown"}
                  for n in nodes if n["id"] not in (gateway, "internet")]
    return nodes, links


def layout(nodes) -> dict[str, tuple[float, float]]:
    ring = [n for n in nodes if n["kind"] != "router"]
    pos = {n["id"]: (400.0, 300.0) for n in nodes if n["kind"] == "router"}
    for i, node in enumerate(ring):
        angle = 2 * math.pi * i / max(len(ring), 1)
        radius = 250 if len(ring) < 20 or i % 2 else 180
        pos[node["id"]] = (400 + radius * math.cos(angle) * 1.3,
                           300 + radius * math.sin(angle))
    return pos


def svg(nodes, links) -> str:
    pos = layout(nodes)
    out = ['<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 800 600" width="800" '
           'height="600" font-family="sans-serif" font-size="11" text-anchor="middle">',
           '<rect x="-2000" y="-2000" width="5000" height="5000" fill="white"/>']
    for link in links:
        (x1, y1), (x2, y2) = pos[link["a"]], pos[link["b"]]
        dash = "" if link["confidence"] == "CONFIRMED" else ' stroke-dasharray="6 4"'
        out.append(f'<line class="{link["confidence"]}" x1="{x1}" y1="{y1}" x2="{x2}" '
                   f'y2="{y2}" stroke="#999"{dash}/>')
    for i, n in enumerate(nodes):
        x, y = pos[n["id"]]
        out.append(f'<g class="node" data-i="{i}"><circle cx="{x}" cy="{y}" r="14" '
                   f'fill="{COLOURS[n["kind"]]}"/><text x="{x}" y="{y + 27}">'
                   f'{html.escape(n["label"])}</text></g>')
    out.append('<text x="400" y="590">Logical view. Solid: confirmed default route. '
               'Dashed: inferred. Physical cabling and Wi-Fi paths: unknown.</text></svg>')
    return "".join(out)


SCRIPT = """
const s=document.querySelector('svg'),$=i=>document.getElementById(i);
let v=[0,0,800,600],drag=null;const set=()=>s.setAttribute('viewBox',v.join(' '));
s.onwheel=e=>{e.preventDefault();const k=e.deltaY>0?1.1:0.9;
v=[v[0]+v[2]*(1-k)/2,v[1]+v[3]*(1-k)/2,v[2]*k,v[3]*k];set()};
s.onmousedown=e=>drag=[e.clientX,e.clientY];onmouseup=()=>drag=null;
onmousemove=e=>{if(!drag)return;const k=v[2]/s.clientWidth;
v[0]-=(e.clientX-drag[0])*k;v[1]-=(e.clientY-drag[1])*k;drag=[e.clientX,e.clientY];set()};
const g=[...document.querySelectorAll('.node')];
g.forEach(n=>n.onclick=()=>$('info').textContent=nodes[n.dataset.i].detail);
function filter(){const q=$('q').value.toLowerCase(),k=$('kind').value;g.forEach(n=>{
const d=nodes[n.dataset.i];n.style.opacity=(!k||d.kind==k)&&
(d.label+d.detail).toLowerCase().includes(q)?1:0.15})}
function save(url,name){const a=document.createElement('a');a.href=url;a.download=name;a.click()}
const data=()=>'data:image/svg+xml;charset=utf-8,'+
encodeURIComponent(new XMLSerializer().serializeToString(s));
function png(){const i=new Image();i.onload=()=>{const c=document.createElement('canvas');
c.width=1600;c.height=1200;c.getContext('2d').drawImage(i,0,0,1600,1200);
save(c.toDataURL(),'topology.png')};i.src=data()}
"""


def write(stem: Path, nodes, links) -> Path:
    stem.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    image = svg(nodes, links)
    safe_json = json.dumps(nodes).replace("<", "\\u003c")
    kinds = "".join(f"<option>{k}</option>" for k in COLOURS)
    page = ('<!doctype html><meta charset="utf-8"><title>Topology</title>'
            '<style>svg{width:100%;height:80vh;cursor:move}</style>'
            '<input id="q" placeholder="Search IP, MAC, name" oninput="filter()"> '
            f'<select id="kind" onchange="filter()"><option value="">All</option>{kinds}</select> '
            '<button onclick="save(data(),\'topology.svg\')">SVG</button> '
            '<button onclick="png()">PNG</button><p id="info">Click a node.</p>'
            f'{image}<script>const nodes={safe_json};{SCRIPT}</script>')
    for suffix, text in ((".svg", image), (".html", page)):
        target = stem.with_suffix(suffix)
        os.close(os.open(target, os.O_CREAT | os.O_WRONLY, 0o600))
        target.write_text(text, encoding="utf-8")
    return stem.with_suffix(".html")


def drawing(nodes, links, scale: float = 0.56) -> Drawing:
    pos = {k: (x, 600 - y) for k, (x, y) in layout(nodes).items()}
    d = Drawing(800 * scale, 600 * scale)
    d.scale(scale, scale)
    for link in links:
        d.add(Line(*pos[link["a"]], *pos[link["b"]], strokeColor=colors.grey,
                   strokeDashArray=None if link["confidence"] == "CONFIRMED" else [6, 4]))
    for n in nodes:
        x, y = pos[n["id"]]
        d.add(Circle(x, y, 14, fillColor=colors.HexColor(COLOURS[n["kind"]])))
        d.add(String(x, y - 28, n["label"][:30], textAnchor="middle", fontSize=13))
    return d
