"""Reads the project's real state/event/rotation/evidence files and returns a safe summary.

SAFETY: every field is copied by name from a whitelist. State files contain generated
decoy passwords and fake keys; they are never copied into the summary.
"""
from __future__ import annotations

import json
from pathlib import Path

from . import project

REAL = "REAL"
SIM = "SIMULATED"
LAYERS = ("network", "system", "software", "data")
ROLES = ("edge_web", "internal_data", "ssh_bastion")
MAX_ALERTS = 25
MAX_ROTATIONS = 12
_TAIL_BYTES = 512 * 1024


def _read_json(path: Path):
    try:
        return json.loads(path.read_text())
    except (OSError, ValueError):
        return None


def _read_jsonl(path: Path) -> list[dict]:
    try:
        with open(path, "rb") as fh:
            fh.seek(0, 2)
            size = fh.tell()
            fh.seek(max(0, size - _TAIL_BYTES))
            raw = fh.read().decode("utf-8", "replace")
    except OSError:
        return []
    lines = raw.splitlines()
    if size > _TAIL_BYTES and lines:
        lines = lines[1:]          # the first line may be cut in half
    out = []
    for line in lines:
        try:
            rec = json.loads(line)
        except ValueError:
            continue
        if isinstance(rec, dict):
            out.append(rec)
    return out


def _layer_summary(layer: str, active: dict, home: Path) -> dict:
    """Whitelisted, secret-free description of one active decoy."""
    if layer == "network":
        return {"label": "Fake SSH server (Cowrie)",
                "lines": [f"SSH banner: {active.get('banner')}", f"host name: {active.get('hostname')}",
                          f"port: {active.get('port')}"],
                "tags": [{"name": "Cowrie logs", "kind": SIM}]}
    if layer == "system":
        # account records hold more fields; only the name is shown
        accounts = [str(a.get("name")) if isinstance(a, dict) else str(a) for a in (active.get("accounts") or [])]
        return {"label": "Decoy account",
                "lines": ["account: " + (", ".join(accounts) or "none")],
                "tags": [{"name": "Account + auth.log", "kind": SIM}]}
    if layer == "software":
        return {"label": "Fake admin web page (Flask)",
                "lines": [f"page: {active.get('route')}", f"template: {active.get('template')}"],
                "tags": [{"name": "Web decoy", "kind": REAL}]}
    path = str(active.get("path") or "")
    exists = bool(path) and (home / "sandbox" / "fs" / path.lstrip("/")).is_file()
    return {"label": "Honeytoken file",
            "lines": [f"file: {path}", f"type: {active.get('kind')}",
                      "file exists: " + ("yes" if exists else "no")],
            "tags": [{"name": "Honeytoken file", "kind": REAL},
                     {"name": "Audit watch (auditd)", "kind": SIM}]}


def collect(home: Path, picks: dict | None = None) -> dict:
    home = Path(home)
    state = _read_json(home / "state.json")
    out: dict = {"backend": "sim", "has_state": isinstance(state, dict), "picks": picks or {}}
    layers = {}
    if isinstance(state, dict):
        out["generation"] = state.get("generation")
        out["role"] = state.get("role")
        out["host"] = state.get("host")
        out["backend"] = state.get("backend", "sim")
        last = state.get("last_rotation") or {}
        out["last_rotation"] = {k: last.get(k) for k in ("action", "at", "generation", "layers", "reason")}
        for layer in LAYERS:
            active = ((state.get("layers") or {}).get(layer) or {}).get("active")
            if isinstance(active, dict):
                s = _layer_summary(layer, active, home)
                s.update(decoy_id=active.get("decoy_id"), generation=active.get("generation"))
                layers[layer] = s
    out["layers"] = layers

    events = _read_jsonl(home / "logs" / "events.jsonl")
    out["event_count"] = len(events)
    alerts = []
    for e in reversed(events[-MAX_ALERTS:]):
        d = e.get("details") if isinstance(e.get("details"), dict) else {}
        sw = e.get("layer") == "software"
        alerts.append({
            "time": e.get("timestamp"), "severity": e.get("severity"), "layer": e.get("layer"),
            "event_type": e.get("event_type"), "technique": e.get("technique_id"),
            "decoy_id": e.get("decoy_id"), "source_ip": e.get("source_ip"),
            "route": d.get("route") if sw else None, "retired": d.get("retired") if sw else None,
        })
    out["alerts"] = alerts

    rot = _read_jsonl(home / "logs" / "rotation.jsonl")
    out["merged"] = sum(1 for r in rot if r.get("action") == "critical_merged")
    hist = [{"time": r.get("ts"), "action": r.get("action"), "generation": r.get("generation"),
             "reason": r.get("reason"), "layers": r.get("layers"), "ok": r.get("ok")}
            for r in rot if r.get("action") in ("init", "rotate")]
    out["rotations"] = list(reversed(hist[-MAX_ROTATIONS:]))
    # old -> new for the most recent rotation (secret-free one-line summaries)
    changes = {}
    last_rot = next((r for r in reversed(rot) if r.get("action") == "rotate" and r.get("ok")), None)
    if last_rot and isinstance(last_rot.get("changes"), dict):
        for layer, ch in last_rot["changes"].items():
            if layer in LAYERS and isinstance(ch, dict):
                changes[layer] = {"old": project.change_summary(layer, ch.get("old")),
                                  "new": project.change_summary(layer, ch.get("new"))}
        out["changes_generation"] = last_rot.get("generation")
    out["changes"] = changes
    out["rotation_total"] = len(hist)

    ev_dir = home / "evidence"
    evidence = []
    if ev_dir.is_dir():
        for d in sorted(p for p in ev_dir.iterdir() if p.is_dir()):
            m = _read_json(d / "manifest.json") or {}
            evidence.append({"name": d.name, "layer": m.get("layer"), "decoy_id": m.get("attacked_decoy_id"),
                             "captured_at": m.get("captured_at"), "related": m.get("related_event_count"),
                             "before_rotation": m.get("captured_before_rotation")})
    out["evidence"] = evidence[-5:]
    out["evidence_total"] = len(evidence)
    return out
