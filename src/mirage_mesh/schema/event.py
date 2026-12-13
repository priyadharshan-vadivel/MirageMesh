"""DecoyAlertEvent: the one record every decoy emits (paper Table II, 13 fields)."""

from __future__ import annotations

from dataclasses import dataclass, field, fields
from datetime import UTC, datetime
from typing import Any

from mirage_mesh.schema import vocab
from mirage_mesh.schema.errors import SchemaValidationError


def _utc_now() -> str:
    return datetime.now(UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _str(name: str, value: object, *, nonempty: bool = False) -> str:
    if not isinstance(value, str) or (nonempty and not value):
        raise SchemaValidationError(name, "must be a non-empty string" if nonempty else "must be a string")
    return value


def _member(name: str, value: object, allowed: tuple[str, ...]) -> None:
    if not isinstance(value, str) or value not in allowed:
        raise SchemaValidationError(name, f"{value!r} not in {list(allowed)}")


@dataclass(frozen=True)
class DecoyAlertEvent:
    decoy_id: str
    decoy_layer: str
    decoy_type: str
    event_action: str
    severity: str
    kill_chain_stage: str | None = None
    mitre_techniques: tuple[str, ...] = ()
    source_ip: str | None = None
    source_port: int | None = None
    username: str | None = None
    details: dict[str, Any] = field(default_factory=dict)
    timestamp: str = ""
    schema_version: str = vocab.SCHEMA_VERSION

    def __post_init__(self) -> None:
        if not self.timestamp:  # auto-filled: ISO-8601 UTC
            object.__setattr__(self, "timestamp", _utc_now())
        if isinstance(self.mitre_techniques, list):
            object.__setattr__(self, "mitre_techniques", tuple(self.mitre_techniques))
        self.validate()

    def validate(self) -> None:
        """Raise SchemaValidationError naming the first offending field."""
        _str("decoy_id", self.decoy_id, nonempty=True)
        _member("decoy_layer", self.decoy_layer, vocab.LAYERS)
        _member("decoy_type", self.decoy_type, vocab.DECOY_TYPES)
        if vocab.LAYER_TO_TYPE[self.decoy_layer] != self.decoy_type:
            raise SchemaValidationError("decoy_type", f"{self.decoy_type!r} not valid for layer {self.decoy_layer!r}")
        _str("event_action", self.event_action, nonempty=True)
        _member("severity", self.severity, vocab.SEVERITIES)
        if self.kill_chain_stage is not None:
            _member("kill_chain_stage", self.kill_chain_stage, vocab.STAGES)
        if not isinstance(self.mitre_techniques, tuple):
            raise SchemaValidationError("mitre_techniques", "must be a list of technique IDs")
        for t in self.mitre_techniques:
            if not isinstance(t, str) or not vocab.TECHNIQUE_RE.match(t):
                raise SchemaValidationError("mitre_techniques", f"{t!r} is not T#### or T####.###")
        if self.source_ip is not None:
            _str("source_ip", self.source_ip)
        if self.source_port is not None and (
            type(self.source_port) is not int or not 0 <= self.source_port <= 65535
        ):
            raise SchemaValidationError("source_port", f"{self.source_port!r} not an integer in 0-65535")
        if self.username is not None:
            _str("username", self.username)
        if not isinstance(self.details, dict):
            raise SchemaValidationError("details", "must be an object")
        try:
            datetime.fromisoformat(_str("timestamp", self.timestamp))
        except ValueError as exc:
            raise SchemaValidationError("timestamp", "not ISO-8601") from exc
        if self.schema_version != vocab.SCHEMA_VERSION:
            raise SchemaValidationError("schema_version", f"must be {vocab.SCHEMA_VERSION!r}")

    def to_fields(self) -> dict[str, Any]:
        """The 13 fields as plain JSON types; unset optional fields (None) are omitted."""
        out: dict[str, Any] = {}
        for f in fields(self):
            v = getattr(self, f.name)
            if v is None:
                continue
            out[f.name] = list(v) if f.name == "mitre_techniques" else v
        return out

    def to_payload(self) -> dict[str, Any]:
        """The ``mirage_mesh`` object of Listing 1: the 12 fields, without ``schema_version``."""
        out = self.to_fields()
        out.pop("schema_version")
        return out

    def to_envelope(self) -> dict[str, Any]:
        """Listing 1 envelope: ``{"mirage_mesh": {...12 fields...}, "schema_version": "1.0"}`` (Q5)."""
        return {vocab.ENVELOPE_KEY: self.to_payload(), "schema_version": self.schema_version}

    @classmethod
    def from_fields(cls, data: object) -> DecoyAlertEvent:
        if not isinstance(data, dict):
            raise SchemaValidationError(vocab.ENVELOPE_KEY, "must be an object")
        unknown = set(data) - set(vocab.FIELDS)
        if unknown:
            raise SchemaValidationError(sorted(unknown)[0], "unknown field")
        required = [f for f in vocab.FIELDS[:5] if f not in data]
        if required:
            raise SchemaValidationError(required[0], "required field missing")
        return cls(**data)

    @classmethod
    def from_envelope(cls, envelope: object) -> DecoyAlertEvent:
        if not isinstance(envelope, dict) or vocab.ENVELOPE_KEY not in envelope:
            raise SchemaValidationError(vocab.ENVELOPE_KEY, "envelope key missing")
        inner = envelope[vocab.ENVELOPE_KEY]
        outer = {k: v for k, v in envelope.items() if k != vocab.ENVELOPE_KEY}
        if set(outer) - {"schema_version"}:
            raise SchemaValidationError(sorted(set(outer) - {"schema_version"})[0], "unknown top-level key")
        if "schema_version" in outer and isinstance(inner, dict):
            # Q5 (decided): we emit Listing 1's layout, schema_version OUTSIDE mirage_mesh. The earlier
            # layout (inside) is still accepted as input (EXTENSION) so old logs stay readable.
            if inner.get("schema_version", outer["schema_version"]) != outer["schema_version"]:
                raise SchemaValidationError("schema_version", "inside and outside values disagree")
            inner = {**inner, "schema_version": outer["schema_version"]}
        return cls.from_fields(inner)
