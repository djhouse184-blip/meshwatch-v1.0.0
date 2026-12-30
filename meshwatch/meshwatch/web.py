import json, os, queue, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

class Bus:
    def __init__(self):
        self.subs = []

    def subscribe(self):
        q = queue.Queue(maxsize=300)
        self.subs.append(q)
        return q

    def publish(self, msg):
        for q in list(self.subs):
            try:
                q.put_nowait(msg)
            except queue.Full:
                try:
                    q.get_nowait()
                except queue.Empty:
                    pass
                try:
                    q.put_nowait(msg)
                except queue.Full:
                    pass

def make_handler(cfg, store, bus, node_id, ui_path):
    timeout = float(cfg["scan_interval"]) * 3 + float(cfg["sync_interval"]) * 3 + 10
    token = cfg.get("web_token") or ""

    class H(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *a):
            pass

        def _json(self, obj, code=200):
            body = json.dumps(obj).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)

        def _authed(self, qs):
            if not token:
                return True
            q = (qs.get("token") or qs.get("t") or [""])[0]
            if q == token:
                return True
            auth = self.headers.get("Authorization", "")
            return auth == "Bearer " + token

        def do_GET(self):
            u = urlparse(self.path)
            qs = parse_qs(u.query)
            if not self._authed(qs):
                return self._json({"error": "unauthorized"}, 401)
            if u.path in ("/", "/index.html"):
                with open(ui_path, "rb") as f:
                    body = f.read()
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                return self.wfile.write(body)
            if u.path == "/api/state":
                now, nodes = time.time(), []
                for n in store.nodes():
                    n["online"] = (now - float(n["last_seen"] or 0)) < timeout
                    nodes.append(n)
                sev = (qs.get("min_sev") or ["info"])[0]
                limit = min(int((qs.get("limit") or ["500"])[0]), 2000)
                return self._json({"self": node_id, "nodes": nodes,
                                   "events": store.events(limit=limit, min_sev=sev),
                                   "now": now})
            if u.path == "/api/stream":
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream")
                self.send_header("Cache-Control", "no-cache")
                self.send_header("Connection", "close")
                self.end_headers()
                q = bus.subscribe()
                try:
                    self.wfile.write(b": connected\n\n")
                    self.wfile.flush()
                    while True:
                        try:
                            msg = q.get(timeout=15)
                            self.wfile.write(("data: %s\n\n" % json.dumps(msg)).encode())
                        except queue.Empty:
                            self.wfile.write(b": ping\n\n")
                        self.wfile.flush()
                except (BrokenPipeError, ConnectionResetError, OSError):
                    pass
                finally:
                    try:
                        bus.subs.remove(q)
                    except ValueError:
                        pass
                return
            return self._json({"error": "not found"}, 404)

    return H

def serve(cfg, store, bus, node_id):
    ui = os.path.join(os.path.dirname(__file__), "webui", "index.html")
    srv = ThreadingHTTPServer((cfg["web_host"], int(cfg["web_port"])),
                              make_handler(cfg, store, bus, node_id, ui))
    srv.daemon_threads = True
    print("[web] http://%s:%d/" % (cfg["web_host"], cfg["web_port"]))
    srv.serve_forever()