"""Data adapter: auditd records carrying the honeytoken watch key -> DecoyAlertEvent.

auditd emits several records per event (SYSCALL, CWD, PATH, PROCTITLE, ...) sharing one serial.
``AuditGrouper`` collects them; ``DataAuditdAdapter`` accepts one group (str or list of lines).
Fields are read with a key=value tokenizer that honours quoted values, so ``uid`` can never be
confused with ``auid``/``euid``/``ouid`` and quoted ``comm``/``exe`` text cannot inject fields.
"""

from __future__ import annotations

import re
from collections import OrderedDict
from typing import Any

from mirage_mesh.adapters.base import Adapter, Context
from mirage_mesh.kb.loader import KnowledgeBase
from mirage_mesh.schema.vocab import LAYER_TO_TYPE

_HEADER = re.compile(r"^type=(?P<type>[A-Z_0-9]+) msg=audit\((?P<ts>\d+\.\d+):(?P<serial>\d+)\):\s*(?P<body>.*)$")
_TOKEN = re.compile(r'(?P<k>[A-Za-z_][A-Za-z0-9_]*)=(?P<v>"[^"]*"|\S*)')
MAX_BLOCK = 65536


def parse_record(line: str) -> tuple[str, str, dict[str, str]] | None:
    """(record type, serial, fields) or None. First occurrence of a field wins."""
    m = _HEADER.match(line.strip())
    if not m:
        return None
    fields: dict[str, str] = {}
    for t in _TOKEN.finditer(m["body"]):
        fields.setdefault(t["k"], t["v"].strip('"'))
    return m["type"], m["serial"], fields


class AuditGrouper:
    """Groups lines by audit serial. A group is complete on its EOE record, when more than
    ``max_pending`` serials are open (oldest is flushed), or on flush()."""

    def __init__(self, max_pending: int = 128) -> None:
        self.max_pending = max_pending
        self._open: OrderedDict[str, list[str]] = OrderedDict()

    def feed(self, line: str) -> list[str]:
        m = _HEADER.match(line.strip())
        if not m:
            return []
        done: list[str] = []
        serial = m["serial"]
        if m["type"] == "EOE":
            if serial in self._open:
                done.append("\n".join(self._open.pop(serial)))
            return done
        self._open.setdefault(serial, []).append(line.strip())
        while len(self._open) > self.max_pending:
            done.append("\n".join(self._open.popitem(last=False)[1]))
        return done

    def flush(self) -> list[str]:
        out = ["\n".join(g) for g in self._open.values()]
        self._open.clear()
        return out


class DataAuditdAdapter(Adapter):
    decoy_type = LAYER_TO_TYPE["data"]

    def __init__(
        self,
        decoy_id: str = "data-honeytoken-01",
        watch_key: str = "mirage_honeytoken",
        kb: KnowledgeBase | None = None,
    ) -> None:
        self.decoy_id = decoy_id
        self.watch_key = watch_key
        self.kb = kb

    def parse_native(self, raw: object) -> dict[str, Any] | None:
        if isinstance(raw, bytes):
            raw = raw.decode("utf-8", "replace")
        if isinstance(raw, list) and all(isinstance(x, str) for x in raw):
            raw = "\n".join(raw)
        if not isinstance(raw, str) or len(raw) > MAX_BLOCK:
            return None
        records = [r for r in map(parse_record, raw.splitlines()) if r]
        # the group must be a single serial: use the serial of the watched SYSCALL record
        sys_rec = next((r for r in records if r[0] == "SYSCALL" and r[2].get("key") == self.watch_key), None)
        if sys_rec is None:
            return None
        serial = sys_rec[1]
        group = [r for r in records if r[1] == serial]
        path = next((r[2]["name"] for r in group if r[0] == "PATH" and "name" in r[2]), None)
        cwd = next((r[2]["cwd"] for r in group if r[0] == "CWD" and "cwd" in r[2]), None)
        return {"native": "auditd.watch_hit", "serial": serial, "sys": sys_rec[2], "path": path, "cwd": cwd}

    def action_of(self, parsed: dict[str, Any]) -> str | None:
        return self.action_for_native(parsed["native"])

    def extract_context(self, parsed: dict[str, Any]) -> Context:
        sysf: dict[str, str] = parsed["sys"]
        details: dict[str, Any] = {"audit_serial": parsed["serial"]}
        for k in ("uid", "auid", "euid"):
            if sysf.get(k, "").isdigit():
                details[k] = int(sysf[k])
        for k in ("comm", "exe"):
            if k in sysf:
                details[k] = sysf[k]
        if parsed["path"] is not None:
            details["path"] = parsed["path"]
        if parsed["cwd"] is not None:
            details["cwd"] = parsed["cwd"]
        return {"details": details}
