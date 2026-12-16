"""L4 data: honeytoken audit rules and auditd record mapping."""
from __future__ import annotations

import re

from .. import schema

_KV = re.compile(r'(\w+)=("([^"]*)"|\S+)')
_MSG = re.compile(r"msg=audit\(([\d.]+):(\d+)\)")
KEY_RE = re.compile(r"^mirage_g(\d{4,})$")


def audit_add_args(profile: dict) -> list[str]:
    return ["-w", profile["path"], "-p", "rwa", "-k", profile["audit_key"]]


def audit_remove_args(profile: dict) -> list[str]:
    return ["-W", profile["path"], "-p", "rwa", "-k", profile["audit_key"]]


def rules_file_text(profiles) -> str:
    """Content of /etc/audit/rules.d/mirage.rules (persists the watches across reboot)."""
    lines = ["## managed by mirage-rotate: do not edit"]
    lines += [" ".join(audit_add_args(p)) for p in profiles]
    return "\n".join(lines) + "\n"


def parse_audit_line(line: str) -> dict | None:
    m = _MSG.search(line)
    if not m:
        return None
    rec = {"_serial": m.group(2), "_time": float(m.group(1))}
    for k, raw, quoted in _KV.findall(line):
        rec[k] = quoted if raw.startswith('"') else raw
    return rec


def audit_lines_to_events(lines, host: str, selftests) -> list[dict]:
    """Group SYSCALL/PATH records by serial and emit one event per mirage_* key hit.

    Records made by the rotation service's own self-test are skipped only when BOTH
    the process ID and a self-test marker for that key match; root activity in
    general is never ignored.
    """
    groups: dict[str, dict] = {}
    for line in lines:
        rec = parse_audit_line(line)
        if rec is None:
            continue
        g = groups.setdefault(rec["_serial"], {"paths": []})
        if rec.get("type") == "SYSCALL":
            g["syscall"] = rec
        elif rec.get("type") == "PATH" and "name" in rec:
            g["paths"].append(rec["name"])
    marks = {(int(s["pid"]), s["key"]) for s in selftests}
    events = []
    for g in groups.values():
        sc = g.get("syscall")
        if not sc:
            continue
        key = sc.get("key", "")
        km = KEY_RE.match(key)
        if not km:
            continue
        pid = int(sc.get("pid", -1))
        if (pid, key) in marks:
            continue
        from datetime import datetime, timezone
        ts = datetime.fromtimestamp(sc["_time"], timezone.utc).isoformat(
            timespec="milliseconds").replace("+00:00", "Z")
        events.append(schema.make_event(
            layer="data", event_type="honeytoken_access", host=host,
            decoy_id=schema.decoy_id("data", int(km.group(1))), timestamp=ts,
            source_ip=None, username=None,
            details={"path": g["paths"][0] if g["paths"] else None, "pid": pid,
                     "uid": sc.get("uid"), "auid": sc.get("auid"), "comm": sc.get("comm"),
                     "exe": sc.get("exe"), "syscall": sc.get("syscall"), "audit_key": key}))
    return events


def sample_event(profile: dict, host: str) -> dict:
    return schema.make_event(
        layer="data", event_type="honeytoken_access", host=host, decoy_id=profile["decoy_id"],
        details={"sample": True, "path": profile["path"], "audit_key": profile["audit_key"]})
