"""Network adapter: Cowrie JSON event log -> DecoyAlertEvent. Read-only; never touches Cowrie."""

from __future__ import annotations

import json
from typing import Any

from mirage_mesh.adapters.base import Adapter, Context
from mirage_mesh.kb.loader import KnowledgeBase
from mirage_mesh.schema.vocab import LAYER_TO_TYPE

MAX_LINE = 65536


class CowrieAdapter(Adapter):
    decoy_type = LAYER_TO_TYPE["network"]

    def __init__(self, decoy_id: str = "network-ssh-cowrie-01", kb: KnowledgeBase | None = None) -> None:
        self.decoy_id = decoy_id
        self.kb = kb

    def parse_native(self, raw: object) -> dict[str, Any] | None:
        if isinstance(raw, bytes):
            raw = raw.decode("utf-8", "replace")
        if not isinstance(raw, str) or len(raw) > MAX_LINE:
            return None
        try:
            obj = json.loads(raw)
        except ValueError:
            return None
        return obj if isinstance(obj, dict) else None

    def action_of(self, parsed: dict[str, Any]) -> str | None:
        eventid = parsed.get("eventid")
        return self.action_for_native(eventid) if isinstance(eventid, str) else None

    def extract_context(self, parsed: dict[str, Any]) -> Context:
        ctx: Context = {}
        if isinstance(parsed.get("src_ip"), str):
            ctx["source_ip"] = parsed["src_ip"]
        if "src_port" in parsed:
            ctx["source_port"] = parsed["src_port"]  # validated by the schema (0-65535)
        if isinstance(parsed.get("username"), str):
            ctx["username"] = parsed["username"]
        details: dict[str, Any] = {}
        # Never copy "password" from Cowrie's log into events.
        for src, dst in (("session", "session"), ("username", "username"), ("input", "input"), ("url", "url")):
            if isinstance(parsed.get(src), str):
                details[dst] = parsed[src]
        ctx["details"] = details
        return ctx
