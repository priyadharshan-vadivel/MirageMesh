"""Software decoy: a fake admin login page with no backend (paper Sec. V, Table IV row 3).

Security rules (enforced by tests/security/test_fake_admin.py):
* The submitted password is never read, stored or logged; only the attempted username is kept.
* The source address is the socket peer address (``request.remote_addr``). X-Forwarded-For is
  ignored; do not put a reverse proxy in front of this decoy.
* Responses never echo user input.
"""

from __future__ import annotations

import logging
import re
from typing import Any

from flask import Flask, render_template, request
from werkzeug.exceptions import RequestEntityTooLarge

from mirage_mesh.adapters.base import Adapter, Context, Sink, normalize
from mirage_mesh.kb.loader import KnowledgeBase
from mirage_mesh.schema.vocab import LAYER_TO_TYPE

ADMIN_ROUTE = "/admin"
MAX_BODY = 4096
MAX_USERNAME = 64
_CTRL = re.compile(r"[\x00-\x1f\x7f]")
log = logging.getLogger(__name__)


class FakeAdminAdapter(Adapter):
    """In-process adapter: ``raw`` is a dict built by the request handler below."""

    decoy_type = LAYER_TO_TYPE["software"]

    def __init__(self, decoy_id: str = "software-fakeadmin-01", kb: KnowledgeBase | None = None) -> None:
        self.decoy_id = decoy_id
        self.kb = kb

    def parse_native(self, raw: object) -> dict[str, Any] | None:
        return raw if isinstance(raw, dict) and {"method", "route"} <= raw.keys() else None

    def action_of(self, parsed: dict[str, Any]) -> str | None:
        return self.action_for_native(f"{parsed['method']} {parsed['route']}")

    def extract_context(self, parsed: dict[str, Any]) -> Context:
        ctx: Context = {"details": {"route": parsed["route"], "method": parsed["method"]}}
        if parsed.get("remote_addr"):
            ctx["source_ip"] = parsed["remote_addr"]
        port = parsed.get("remote_port")
        if isinstance(port, int):
            ctx["source_port"] = port
        if parsed.get("username"):
            ctx["username"] = parsed["username"]
        return ctx


def _clean_username(value: object) -> str | None:
    if not isinstance(value, str) or not value:
        return None
    return _CTRL.sub("?", value)[:MAX_USERNAME]


def create_app(emitter: Sink | None = None, decoy_id: str = "software-fakeadmin-01") -> Flask:
    app = Flask(__name__)
    app.config["MAX_CONTENT_LENGTH"] = MAX_BODY
    adapter = FakeAdminAdapter(decoy_id)

    def record(username: str | None) -> None:
        port = request.environ.get("REMOTE_PORT")
        raw = {
            "method": request.method,
            "route": ADMIN_ROUTE,
            "username": username,
            "remote_addr": request.remote_addr,  # socket peer only; never X-Forwarded-For
            "remote_port": int(port) if isinstance(port, str | int) and str(port).isdigit() else None,
        }
        try:
            normalize(adapter, raw, emitter)
        except Exception:  # the decoy must keep answering like a normal page
            log.exception("fake_admin: event could not be recorded")

    @app.route(ADMIN_ROUTE, methods=["GET", "POST"])
    def admin() -> str | tuple[str, int]:
        if request.method == "GET":
            record(None)
            return render_template("login.html", error=None)
        try:
            username = _clean_username(request.form.get("username"))  # the password field is never read
        except RequestEntityTooLarge:
            username = None
        record(username)
        return render_template("login.html", error="Invalid credentials"), 401

    return app
