"""DecoyAlertEvent: the 13-field event shared by every decoy layer.

PROVISIONAL [ASSUMPTION]: the Phase II document fixes 13 fields, schema_version
"1.0" and 5 mandatory closed-vocabulary fields, but not the field names. These
names come from section 6.1 of MIRAGE_MESH_PHASE2_BUILD.md. When the Phase I
schema is available, change only this file and phase1_adapter.py.
"""
from __future__ import annotations

import ipaddress
import re
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone

SCHEMA_VERSION = "1.0"

FIELDS = (
    "schema_version", "layer", "event_type", "severity", "technique_id",   # mandatory
    "event_id", "timestamp", "host", "decoy_id", "kill_chain_stage",
    "source_ip", "username", "details",
)
MANDATORY = FIELDS[:5]
assert len(FIELDS) == 13

LAYERS = ("network", "system", "software", "data")
SEVERITIES = ("medium", "high", "critical")
TECHNIQUES = ("T1046", "T1059", "T1078", "T1105", "T1110", "T1548", "T1552", "T1595")


@dataclass(frozen=True)
class EventTypeRule:
    layers: frozenset
    severity: str
    technique: str
    stage: str   # ATT&CK tactic used as kill-chain stage [ASSUMPTION]


# Table 6.2. Severities of file_download, privilege_attempt and retired routes,
# and the brute_force threshold, are [ASSUMPTION] values from the build manual.
EVENT_TYPES = {
    "probe":             EventTypeRule(frozenset({"network"}), "medium", "T1046", "discovery"),
    "auth_failed":       EventTypeRule(frozenset({"network", "system", "software"}), "medium", "T1110", "credential_access"),
    "brute_force":       EventTypeRule(frozenset(LAYERS), "high", "T1110", "credential_access"),
    "admin_scan":        EventTypeRule(frozenset({"software"}), "high", "T1595", "reconnaissance"),
    "file_download":     EventTypeRule(frozenset({"network"}), "high", "T1105", "command_and_control"),
    "decoy_login":       EventTypeRule(frozenset({"network", "system"}), "critical", "T1078", "initial_access"),
    "privilege_attempt": EventTypeRule(frozenset({"system"}), "critical", "T1548", "privilege_escalation"),
    "shell_command":     EventTypeRule(frozenset({"network"}), "critical", "T1059", "execution"),
    "honeytoken_access": EventTypeRule(frozenset({"data"}), "critical", "T1552", "credential_access"),
}

_DECOY_ID_RE = re.compile(r"^(network|system|software|data)-g(\d{4,})$")
_SECRET_KEY_RE = re.compile(r"(passw|passwd|pwd|secret_input)", re.IGNORECASE)


class SchemaError(ValueError):
    def __init__(self, errors):
        self.errors = list(errors)
        super().__init__("; ".join(self.errors))


def decoy_id(layer: str, generation: int) -> str:
    if layer not in LAYERS:
        raise ValueError(f"unknown layer {layer!r}")
    return f"{layer}-g{int(generation):04d}"


def parse_decoy_id(value: str) -> tuple[str, int]:
    m = _DECOY_ID_RE.match(value or "")
    if not m:
        raise ValueError(f"bad decoy_id {value!r}")
    return m.group(1), int(m.group(2))


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _is_utc_iso(value) -> bool:
    if not isinstance(value, str):
        return False
    try:
        dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return False
    return dt.tzinfo is not None and dt.utcoffset().total_seconds() == 0


def _is_uuid4(value) -> bool:
    try:
        return isinstance(value, str) and uuid.UUID(value).version == 4
    except ValueError:
        return False


def _password_keys(obj, path="details"):
    """Yield paths of keys that look like a submitted password."""
    if isinstance(obj, dict):
        for k, v in obj.items():
            here = f"{path}.{k}"
            if isinstance(k, str) and _SECRET_KEY_RE.search(k) and not k.lower().endswith("_length"):
                yield here
            yield from _password_keys(v, here)
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            yield from _password_keys(v, f"{path}[{i}]")


def validate_event(event) -> list[str]:
    """Return a list of problems. An empty list means the event is valid."""
    if not isinstance(event, dict):
        return [f"event must be an object, got {type(event).__name__}"]
    errors = []
    for k in event:
        if k not in FIELDS:
            errors.append(f"unknown field {k!r} (schema has exactly 13 fields)")
    for k in MANDATORY:
        if k not in event:
            errors.append(f"missing mandatory field {k!r}")
    for k in FIELDS[5:]:
        if k not in event:
            errors.append(f"missing field {k!r}")

    def vocab(field, allowed):
        if field in event and event[field] not in allowed:
            errors.append(f"{field}={event[field]!r} is outside the closed vocabulary")

    if "schema_version" in event and event["schema_version"] != SCHEMA_VERSION:
        errors.append(f"schema_version={event['schema_version']!r} is outside the closed vocabulary")
    vocab("layer", LAYERS)
    vocab("event_type", EVENT_TYPES)
    vocab("severity", SEVERITIES)
    vocab("technique_id", TECHNIQUES)

    rule = EVENT_TYPES.get(event.get("event_type"))
    if rule and event.get("layer") in LAYERS:
        if event["layer"] not in rule.layers:
            errors.append(f"event_type {event['event_type']!r} not allowed on layer {event['layer']!r}")
        if event.get("severity") in SEVERITIES and event["severity"] != rule.severity:
            errors.append(f"severity for {event['event_type']!r} must be {rule.severity!r}")
        if event.get("technique_id") in TECHNIQUES and event["technique_id"] != rule.technique:
            errors.append(f"technique_id for {event['event_type']!r} must be {rule.technique!r}")

    if "event_id" in event and not _is_uuid4(event["event_id"]):
        errors.append("event_id must be a UUID4 string")
    if "timestamp" in event and not _is_utc_iso(event["timestamp"]):
        errors.append("timestamp must be ISO 8601 in UTC")
    for f in ("host", "kill_chain_stage"):
        if f in event and not (isinstance(event[f], str) and event[f].strip()):
            errors.append(f"{f} must be a non-empty string")
    if "decoy_id" in event:
        m = _DECOY_ID_RE.match(event["decoy_id"]) if isinstance(event["decoy_id"], str) else None
        if not m:
            errors.append("decoy_id must look like '<layer>-g0007'")
        elif event.get("layer") in LAYERS and m.group(1) != event["layer"]:
            errors.append("decoy_id layer does not match layer")
    if "source_ip" in event and event["source_ip"] is not None:
        try:
            ipaddress.ip_address(event["source_ip"])
        except (ValueError, TypeError):
            errors.append(f"source_ip {event['source_ip']!r} is not a valid IP address")
    if "username" in event and event["username"] is not None and not isinstance(event["username"], str):
        errors.append("username must be a string or null")
    if "details" in event:
        if not isinstance(event["details"], dict):
            errors.append("details must be an object")
        else:
            for p in _password_keys(event["details"]):
                errors.append(f"{p}: a submitted password must never be stored (store its length)")
    return errors


def check_event(event) -> dict:
    errors = validate_event(event)
    if errors:
        raise SchemaError(errors)
    return event


def normalize_event(raw) -> dict:
    """Fill absent optional fields (6-13) with defaults, then validate.

    Mandatory fields are never invented. The input is not modified.
    """
    if not isinstance(raw, dict):
        raise SchemaError([f"event must be an object, got {type(raw).__name__}"])
    ev = dict(raw)
    ev.setdefault("event_id", str(uuid.uuid4()))
    ev.setdefault("timestamp", utc_now())
    rule = EVENT_TYPES.get(ev.get("event_type"))
    if rule is not None:
        ev.setdefault("kill_chain_stage", rule.stage)
    for f in ("source_ip", "username"):
        ev.setdefault(f, None)
    ev.setdefault("details", {})
    return check_event(ev)


def make_event(*, layer, event_type, host, decoy_id, source_ip=None, username=None,
               details=None, timestamp=None, event_id=None) -> dict:
    """Build a valid event. Severity, technique and stage come from table 6.2."""
    rule = EVENT_TYPES.get(event_type)
    if rule is None:
        raise SchemaError([f"event_type={event_type!r} is outside the closed vocabulary"])
    ev = {
        "schema_version": SCHEMA_VERSION,
        "layer": layer,
        "event_type": event_type,
        "severity": rule.severity,
        "technique_id": rule.technique,
        "event_id": event_id or str(uuid.uuid4()),
        "timestamp": timestamp or utc_now(),
        "host": host,
        "decoy_id": decoy_id,
        "kill_chain_stage": rule.stage,
        "source_ip": source_ip,
        "username": username,
        "details": dict(details or {}),
    }
    return check_event(ev)
