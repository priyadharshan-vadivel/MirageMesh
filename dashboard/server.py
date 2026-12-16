"""One-page dashboard server. Standard library only; binds 127.0.0.1; no internet or CDN files."""
from __future__ import annotations

import json
import os
import signal
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from . import actions, data, project
from .stack import ROOT, Stack, port_busy, port_owner

HERE = Path(__file__).parent
PAGE = HERE / "index.html"
# the only files ever served (no directory access)
STATIC = {"/": ("index.html", "text/html; charset=utf-8"), "/index.html": ("index.html", "text/html; charset=utf-8"),
          "/style.css": ("style.css", "text/css; charset=utf-8"),
          "/app.js": ("app.js", "application/javascript; charset=utf-8")}
DASH_PORT = int(os.environ.get("DASH_PORT", "8765"))
WEB_PORT = int(os.environ.get("DASH_WEB_PORT", "8081"))
BIND = "127.0.0.1"


class App:
    """Everything the handler needs; swapped out in tests."""

    def __init__(self, home: Path, picks: dict, stack: Stack | None = None, port: int = DASH_PORT):
        self.home, self.picks, self.stack, self.port = Path(home), picks, stack, port
        self.lock = threading.Lock()          # one action at a time (stage 2)
        self._static = None

    def state(self) -> dict:
        s = data.collect(self.home, self.picks)
        s["processes"] = self.stack.healthy() if self.stack else {}
        return s

    def static(self) -> dict:
        if self._static is None:
            self._static = project.static_payload(self.stack)
        return self._static

    def host_ok(self, host: str | None) -> bool:
        # reject foreign Host headers (DNS rebinding); only our own address is served
        return host in (f"127.0.0.1:{self.port}", f"localhost:{self.port}")


def make_handler(app: App):
    class Handler(BaseHTTPRequestHandler):
        server_version = "MirageDashboard"

        def log_message(self, *a):       # keep the console quiet
            pass

        def _send(self, code: int, body: bytes, ctype: str):
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline'; "
                             "script-src 'self'; connect-src 'self'; img-src 'self' data:")
            self.end_headers()
            self.wfile.write(body)

        def _json(self, code: int, obj):
            self._send(code, json.dumps(obj).encode(), "application/json")

        def do_GET(self):
            if not app.host_ok(self.headers.get("Host")):
                return self._json(403, {"error": "bad host"})
            path = self.path.split("?", 1)[0]
            if path in STATIC:
                name, ctype = STATIC[path]
                return self._send(200, (HERE / name).read_bytes(), ctype)
            if path == "/api/static":
                return self._json(200, app.static())
            if path == "/api/state":
                return self._json(200, app.state())
            self._json(404, {"error": "not found"})

        def do_POST(self):
            # fixed action names only; the request body is never read
            if not app.host_ok(self.headers.get("Host")):
                return self._json(403, {"error": "bad host"})
            origin = self.headers.get("Origin")
            own = "http://" + str(self.headers.get("Host"))
            if self.headers.get("X-Dashboard") != "1" or (origin and origin != own):
                return self._json(403, {"error": "forbidden"})
            prefix = "/api/action/"
            name = self.path[len(prefix):] if self.path.startswith(prefix) else ""
            if name not in actions.ACTIONS:
                return self._json(404, {"error": "unknown action"})
            if app.stack is None:
                return self._json(503, {"ok": False, "title": name, "error": "actions unavailable", "output": ""})
            if not app.lock.acquire(blocking=False):
                return self._json(409, {"ok": False, "title": actions.ACTIONS[name],
                                        "error": "another action is still running", "output": ""})
            try:
                self._json(200, actions.run_action(name, app.stack))
            finally:
                app.lock.release()

    return Handler


def main() -> int:
    for port, what in ((DASH_PORT, "the dashboard"), (WEB_PORT, "the web decoy")):
        if port_busy(port):
            print(f"ERROR: port {port} is already in use ({port_owner(port)}), so {what} cannot start.\n"
                  f"Close that program, or choose other ports: DASH_PORT=... DASH_WEB_PORT=...", file=sys.stderr)
            return 2
    stack = Stack(ROOT / "dashboard-run", WEB_PORT)

    def bye(*_):
        raise SystemExit(0)
    for sig in (signal.SIGTERM, signal.SIGHUP, signal.SIGINT):
        signal.signal(sig, bye)
    try:
        print("starting web decoy, generation 1 and collector (backend=sim)...", flush=True)
        stack.start()
        picks = stack.selector_picks(data.ROLES)
        app = App(stack.home, picks, stack, DASH_PORT)
        app.static()                       # read results/status and run the selector once, before serving
        httpd = ThreadingHTTPServer((BIND, DASH_PORT), make_handler(app))
        print(f"READY http://{BIND}:{DASH_PORT}  (web decoy on {BIND}:{WEB_PORT}; press Ctrl-C to stop)", flush=True)
        httpd.serve_forever()
    except RuntimeError as e:
        print(f"ERROR: {e}", file=sys.stderr)
        return 1
    finally:
        stack.stop()
        print("stopped web decoy and collector", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
