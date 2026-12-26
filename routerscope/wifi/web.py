"""Click-to-measure page, served only on 127.0.0.1 behind a random token."""
import json
import secrets
from http.server import BaseHTTPRequestHandler, HTTPServer

from routerscope.utils.command import CommandError
from routerscope.wifi import survey

PAGE = """<!doctype html><meta charset="utf-8"><title>RouterScope survey</title>
<style>body{font:14px sans-serif;margin:1em;color-scheme:light dark}
#w{position:relative;display:inline-block;max-width:100%}img{max-width:100%;cursor:crosshair;display:block}
i{position:absolute;width:12px;height:12px;margin:-6px;border:2px solid #000;border-radius:50%;
background:#2b7bd9;pointer-events:none}button,input{margin:0 .5em .5em 0}</style>
<p>Walk to a spot, then click it on the plan.</p>
<label>Manual dBm (leave empty to measure) <input id="d" type="number" max="0" min="-120"></label>
<label>AP address for manual value <input id="b" placeholder="manual"></label>
<button id="u">Undo last point</button><button id="f">Finish</button>
<p id="s">Ready.</p><div id="w"><img id="p" src="plan.png" alt="floor plan"></div>
<script>
const $=i=>document.getElementById(i);let busy=false;
async function send(path,body){const r=await fetch(path,{method:'POST',
headers:{'Content-Type':'application/json'},body:JSON.stringify(body||{})});return r.json()}
function draw(points){document.querySelectorAll('i').forEach(e=>e.remove());
for(const p of points){const e=document.createElement('i');
e.style.left=p[0]/$('p').naturalWidth*100+'%';e.style.top=p[1]/$('p').naturalHeight*100+'%';
$('w').append(e)}}
$('p').onclick=async e=>{if(busy)return;busy=true;$('s').textContent='Measuring, stay still...';
const k=$('p').naturalWidth/$('p').clientWidth;
try{const r=await send('point',{x:Math.floor(e.offsetX*k),y:Math.floor(e.offsetY*k),
dbm:$('d').value,bssid:$('b').value});$('s').textContent=r.message;draw(r.points)}
catch(x){$('s').textContent='Lost contact with RouterScope.'}busy=false};
$('u').onclick=async()=>{const r=await send('undo');$('s').textContent=r.message;draw(r.points)};
$('f').onclick=async()=>{await send('finish');$('s').textContent='Finished. Return to the terminal.'};
send('list').then(r=>draw(r.points));
</script>"""


def handle_action(item: survey.Survey, action: str, body: dict) -> dict:
    """The page's operations, separate from HTTP so they can be tested."""
    message = ""
    try:
        if action == "point":
            x, y = int(body["x"]), int(body["y"])
            if str(body.get("dbm", "")).strip():
                readings = [{"dbm": int(body["dbm"]), "source": "manual",
                             "bssid": str(body.get("bssid") or "manual")[:32]}]
            else:
                readings = survey.capture()
            item.add(x, y, readings)
            message = f"Saved at {x},{y}: " + ", ".join(
                f"{r.get('ssid') or r['bssid']} {r['dbm']} dBm" for r in readings[:4])
        elif action == "undo":
            message = "Removed the last point." if item.undo() else "Nothing to undo."
    except (ValueError, KeyError, TypeError, OSError, CommandError) as exc:
        message = f"Not saved: {exc}"
    points = sorted({(int(r["x"]), int(r["y"])) for r in item.rows()})
    return {"message": message or f"{len(points)} saved point(s).", "points": points}


def create_server(item: survey.Survey) -> tuple[HTTPServer, str]:
    if not item.floorplan:
        raise survey.SurveyError("Add a floor plan first.")
    token = secrets.token_urlsafe(16)

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def _route(self) -> str | None:
            expected = f"127.0.0.1:{self.server.server_port}"
            prefix = f"/{token}/"
            if self.headers.get("Host") != expected or not self.path.startswith(prefix):
                self.send_error(403)
                return None
            return self.path[len(prefix):]

        def _reply(self, body: bytes, kind: str) -> None:
            self.send_response(200)
            self.send_header("Content-Type", kind)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            route = self._route()
            if route == "":
                self._reply(PAGE.encode(), "text/html; charset=utf-8")
            elif route == "plan.png":
                self._reply(item.floorplan.read_bytes(), "image/png")
            elif route is not None:
                self.send_error(404)

        def do_POST(self):
            route = self._route()
            if route is None:
                return
            try:
                length = int(self.headers.get("Content-Length", 0))
                if not 0 <= length <= 1000:
                    raise ValueError("size")
                body = json.loads(self.rfile.read(length) or b"{}")
                if not isinstance(body, dict):
                    raise ValueError("shape")
            except ValueError:
                self.send_error(400)
                return
            if route == "finish":
                self.server.finished = True
            self._reply(json.dumps(handle_action(item, route, body)).encode(),
                        "application/json")

    server = HTTPServer(("127.0.0.1", 0), Handler)
    server.finished = False
    server.timeout = 1
    return server, f"http://127.0.0.1:{server.server_port}/{token}/"


def serve(server: HTTPServer) -> None:
    """Run until the page says Finish (Ctrl-C also stops)."""
    try:
        while not server.finished:
            server.handle_request()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
