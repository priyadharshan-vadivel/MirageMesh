"""System adapter: host auth log lines about the decoy account -> DecoyAlertEvent.

Matching is by whole user name: the account is captured from a fixed, anchored message pattern
and compared for equality, so ``backup-administrator``, ``admin-backup``, ``xbackup-admin`` (and
also ``backup-admin-2``, ``dev-backup-admin``, which a plain ``\\b`` regex would match because ``-``
is a non-word character) never produce events. Text appended to the user field cannot inject
a match because the message patterns are anchored at the start of the message.
"""

from __future__ import annotations

import re
from typing import Any

from mirage_mesh.adapters.base import Adapter, Context
from mirage_mesh.kb.loader import KnowledgeBase
from mirage_mesh.schema.vocab import LAYER_TO_TYPE

_LINE = re.compile(
    r"^(?P<ts>\d{4}-\d\d-\d\dT\S+|[A-Z][a-z]{2}\s+\d+\s\d\d:\d\d:\d\d)\s+(?P<host>\S+)\s+"
    r"(?P<proc>[A-Za-z0-9_./-]+)(?:\[\d+\])?:\s+(?P<msg>.*)$"
)
_FAILED = re.compile(r"^Failed password for (?:invalid user )?(?P<user>\S+) from (?P<ip>\S+) port (?P<port>\d+)")
_SESSION = re.compile(r"^pam_unix\([^)]*\): session opened for user (?P<user>[^\s(]+)\(uid=\d+\)")
_SUDO = re.compile(r"^(?P<user>\S+)\s+: .*?COMMAND=(?P<cmd>.*)$")
MAX_LINE = 4096


class AuthLogAdapter(Adapter):
    decoy_type = LAYER_TO_TYPE["system"]

    def __init__(
        self, decoy_id: str = "system-account-01", account: str = "backup-admin", kb: KnowledgeBase | None = None
    ) -> None:
        self.decoy_id = decoy_id
        self.account = account
        self.kb = kb

    def parse_native(self, raw: object) -> dict[str, Any] | None:
        if isinstance(raw, bytes):
            raw = raw.decode("utf-8", "replace")
        if not isinstance(raw, str) or len(raw) > MAX_LINE:
            return None
        m = _LINE.match(raw.strip())
        if not m:
            return None
        proc, msg = m["proc"], m["msg"]
        found: tuple[str, re.Match[str]] | None = None
        if proc == "sshd" and (f := _FAILED.match(msg)):
            found = ("sshd.failed_password", f)
        elif (s := _SESSION.match(msg)) and proc != "CRON":
            found = ("pam.session_opened", s)
        elif proc == "sudo" and (d := _SUDO.match(msg)):
            found = ("sudo.command", d)
        if found is None or found[1]["user"] != self.account:  # whole-name equality
            return None
        native, hit = found
        return {"native": native, "proc": proc, "host": m["host"], "ts": m["ts"], "groups": hit.groupdict()}

    def action_of(self, parsed: dict[str, Any]) -> str | None:
        return self.action_for_native(parsed["native"])

    def extract_context(self, parsed: dict[str, Any]) -> Context:
        g = parsed["groups"]
        ctx: Context = {"username": g["user"]}
        if "ip" in g:
            ctx["source_ip"] = g["ip"]
            ctx["source_port"] = int(g["port"])
        details: dict[str, Any] = {"process": parsed["proc"], "host": parsed["host"]}
        if "cmd" in g:
            details["command"] = g["cmd"]
        ctx["details"] = details
        return ctx
