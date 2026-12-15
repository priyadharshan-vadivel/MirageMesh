"""L3 software decoy: a real Flask app with one catch-all route and a swappable route table.

Flask refuses add_url_rule() after the first request, so routes are never added:
the catch-all looks each request up in a RouteTable snapshot (section 7, L3).
The rotation engine writes run/web_routes.json; the running server reloads it
when the file changes, so rotation needs no server restart.
"""
from __future__ import annotations

import ipaddress
import json
import os
import threading
import time
from collections import defaultdict, deque
from pathlib import Path
from types import MappingProxyType

from flask import Flask, abort, request
from jinja2 import Environment

from . import schema

SELFTEST_HEADER = "X-Mirage-Selftest"


class RouteTable:
    """Immutable snapshot (active, retired), swapped in one assignment.

    active / retired map a route to its metadata (decoy_id, template, title).
    """

    def __init__(self, active=None, retired=None):
        self._snap = (MappingProxyType(dict(active or {})), MappingProxyType(dict(retired or {})))
        self._lock = threading.Lock()

    def snapshot(self):
        return self._snap

    def swap(self, new_active: dict):
        with self._lock:
            old_active, old_retired = self._snap
            retired = {**old_retired, **old_active}
            for r in new_active:
                retired.pop(r, None)
            self._snap = (MappingProxyType(dict(new_active)), MappingProxyType(retired))


class FileRouteTable(RouteTable):
    """RouteTable that reloads itself when the routes file written by the engine changes."""

    def __init__(self, path):
        super().__init__()
        self.path = Path(path)
        self._sig = None
        self.refresh()

    def refresh(self):
        try:
            st = os.stat(self.path)
        except FileNotFoundError:
            return
        sig = (st.st_ino, st.st_mtime_ns, st.st_size)
        if sig == self._sig:
            return
        with self._lock:
            try:
                data = json.loads(self.path.read_text())
            except (ValueError, FileNotFoundError):
                return                      # keep serving the last good table
            self._snap = (MappingProxyType(dict(data.get("active", {}))),
                          MappingProxyType(dict(data.get("retired", {}))))
            self._sig = sig

    def snapshot(self):
        self.refresh()
        return self._snap


_BASE = """<!doctype html><html><head><meta charset="utf-8"><title>{{ title }}</title>
<meta name="viewport" content="width=device-width, initial-scale=1"><style>{{ css }}</style></head>
<body><div class="box">{{ body|safe }}
<form method="post" autocomplete="off">
<label>{{ user_label }}</label><input name="username" required>
<label>Password</label><input name="password" type="password" required>
<button type="submit">{{ button }}</button></form>
{% if error %}<p class="err">{{ error }}</p>{% endif %}
<p class="foot">{{ footer }}</p></div></body></html>"""

_JINJA = Environment(autoescape=True)

TEMPLATES = {
    "corporate_sso": {
        "css": "body{font-family:Segoe UI,Arial;background:#eef2f7}.box{max-width:360px;margin:8% auto;background:#fff;"
               "padding:32px;border-radius:6px;box-shadow:0 2px 8px #0002}input{width:100%;padding:8px;margin:6px 0 14px}"
               "button{width:100%;padding:10px;background:#1a4f9c;color:#fff;border:0}.err{color:#b00}.foot{font-size:11px;color:#777}",
        "body": "<h2>{title}</h2><p>Sign in with your corporate account.</p>",
        "user_label": "Email or username", "button": "Sign in",
        "footer": "Authorised use only. Activity is logged.",
    },
    "network_appliance": {
        "css": "body{font-family:Verdana;background:#222;color:#ddd}.box{max-width:320px;margin:10% auto;border:1px solid #555;"
               "padding:24px;background:#2d2d2d}input{width:100%;margin:4px 0 12px;background:#111;color:#eee;border:1px solid #666;padding:6px}"
               "button{padding:6px 18px}.err{color:#f66}.foot{font-size:10px;color:#888}",
        "body": "<h3>{title}</h3><p>Firmware 7.2.4 build 1183</p>",
        "user_label": "User", "button": "Login",
        "footer": "Session will expire after 10 minutes of inactivity.",
    },
    "devops_console": {
        "css": "body{font-family:Helvetica,Arial;background:#fafafa}.box{max-width:400px;margin:7% auto;padding:28px;"
               "border-top:4px solid #2e7d32;background:#fff}input{width:100%;padding:8px;margin:6px 0 14px}"
               "button{padding:9px 20px;background:#2e7d32;color:#fff;border:0}.err{color:#c62828}.foot{font-size:11px;color:#999}",
        "body": "<h2>{title}</h2><p>Log in to continue to the dashboard.</p>",
        "user_label": "Username", "button": "Log in",
        "footer": "v2.14.3",
    },
}


def render_login(meta: dict, error: str | None = None) -> str:
    t = TEMPLATES.get(meta.get("template"), TEMPLATES["corporate_sso"])
    title = meta.get("title", "Sign in")
    return _JINJA.from_string(_BASE).render( title=title, css=t["css"], body=t["body"].format(title=title),
        user_label=t["user_label"], button=t["button"], footer=t["footer"], error=error)


class _Window:
    """Per-IP sliding window counter."""

    def __init__(self, seconds):
        self.seconds = seconds
        self._hits = defaultdict(deque)
        self._lock = threading.Lock()

    def hit(self, key, now) -> int:
        with self._lock:
            dq = self._hits[key]
            dq.append(now)
            while dq and dq[0] <= now - self.seconds:
                dq.popleft()
            return len(dq)

    def reset(self, key):
        with self._lock:
            self._hits.pop(key, None)


def _valid_nonce(nonce_path: Path, nonce: str) -> bool:
    try:
        table = json.loads(nonce_path.read_text())
    except (FileNotFoundError, ValueError):
        return False
    exp = table.get(nonce)
    return exp is not None and exp > time.time()


def create_app(table: RouteTable, pipeline, *, host: str, web_cfg: dict, nonce_path=None,
               clock=time.monotonic) -> Flask:
    app = Flask(__name__)
    rate = _Window(60)
    fails = _Window(web_cfg.get("brute_force_window_seconds", 60))
    misses = _Window(60)
    limit = int(web_cfg.get("rate_limit_per_minute", 30))
    bf_n = int(web_cfg.get("brute_force_failures", 5))
    scan_n = int(web_cfg.get("scan_404_threshold", 20))
    nonce_path = Path(nonce_path) if nonce_path else None

    def is_selftest(ip):
        nonce = request.headers.get(SELFTEST_HEADER)
        if not nonce or nonce_path is None:
            return None
        try:
            loopback = ipaddress.ip_address(ip).is_loopback
        except ValueError:
            loopback = False
        # a forged header from outside is ignored and the request is a normal alert
        return nonce if loopback and _valid_nonce(nonce_path, nonce) else None

    def emit(event_type, meta, ip, username=None, selftest_nonce=None, **details):
        d = {"route": details.pop("route"), "method": request.method,
             "user_agent": request.headers.get("User-Agent", "")[:200], **details}
        if selftest_nonce:
            d["self_test"] = True
            d["selftest_nonce"] = selftest_nonce
        ev = schema.make_event(layer="software", event_type=event_type, host=host,
                               decoy_id=meta["decoy_id"], source_ip=ip, username=username, details=d)
        pipeline.process(ev, selftest=bool(selftest_nonce))

    @app.after_request
    def _headers(resp):
        resp.headers["Server"] = "nginx"
        return resp

    @app.route("/", defaults={"path": ""}, methods=["GET", "POST"])
    @app.route("/<path:path>", methods=["GET", "POST"])
    def catch_all(path):
        route = "/" + path.rstrip("/")
        ip = request.remote_addr               # never X-Forwarded-For
        active, retired = table.snapshot()
        now = clock()

        if route in active or route in retired:
            is_active = route in active
            meta = active[route] if is_active else retired[route]
            nonce = is_selftest(ip)
            limited = False
            if not nonce:
                limited = rate.hit(ip, now) > limit
            base = {"route": route, "retired": not is_active, "template": meta.get("template")}
            if limited:
                base["rate_limited"] = True

            if is_active and request.method == "POST":
                username = (request.form.get("username") or "")[:64] or None
                pw_len = len(request.form.get("password") or "")   # length only, never the value
                emit("auth_failed", meta, ip, username=username, selftest_nonce=nonce,
                     password_length=pw_len, **base)
                if not nonce and fails.hit(ip, now) >= bf_n:
                    fails.reset(ip)
                    emit("brute_force", meta, ip, username=username,
                         failures=bf_n, window_seconds=fails.seconds, **base)
                if limited:
                    return "Too Many Requests", 429
                return render_login(meta, error="Invalid username or password."), 200

            emit("admin_scan", meta, ip, selftest_nonce=nonce, **base)
            if limited:
                return "Too Many Requests", 429
            if is_active:
                return render_login(meta), 200
            abort(404)                               # retired path: 404, but it alerted

        # unknown path: plain 404; many in a minute from one IP = scanning
        if active and misses.hit(ip, now) >= scan_n:
            misses.reset(ip)
            meta = next(iter(active.values()))
            emit("admin_scan", meta, ip, route=route, reason="path_scanning",
                 unknown_paths=scan_n, retired=False)
        abort(404)

    return app


def serve(table, pipeline, *, host, web_cfg, nonce_path, bind="127.0.0.1", port=8080):
    """Run the decoy as ONE process (several workers would each hold their own table)."""
    from werkzeug.serving import make_server
    if bind not in ("127.0.0.1", "::1", "localhost"):
        raise ValueError("the sim build only binds to 127.0.0.1 (lab safety rule)")
    app = create_app(table, pipeline, host=host, web_cfg=web_cfg, nonce_path=nonce_path)
    return make_server(bind, port, app, threaded=True)
