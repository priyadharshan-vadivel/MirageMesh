"""Load and check the knowledge base M_d (Sec. IV): a total function per decoy type."""

from __future__ import annotations

import tomllib
from functools import cache
from pathlib import Path
from typing import Any, NamedTuple

from mirage_mesh.schema import vocab
from mirage_mesh.schema.errors import KnowledgeBaseError, SchemaValidationError
from mirage_mesh.schema.event import DecoyAlertEvent

DEFAULT_PATH = Path(__file__).with_name("knowledge_base.toml")
# The KB never emits "low": Table III classes are medium / high / critical.
KB_SEVERITIES = ("medium", "high", "critical")


class KBEntry(NamedTuple):
    severity: str
    stage: str
    techniques: tuple[str, ...]
    action_class: str
    native: str


class KnowledgeBase:
    def __init__(self, table: dict[tuple[str, str], KBEntry]) -> None:
        self._table = table

    def lookup(self, decoy_type: str, action: str) -> KBEntry | None:
        """M_d(p). None when ``action`` is outside the domain of the decoy (Alg. 1 step 2)."""
        return self._table.get((decoy_type, action))

    def action_for(self, decoy_type: str, native: str) -> str | None:
        """Action whose native trigger is ``native`` (None if outside the decoy's domain)."""
        for (t, a), e in self._table.items():
            if t == decoy_type and e.native == native:
                return a
        return None

    def actions(self, decoy_type: str) -> tuple[str, ...]:
        return tuple(a for (t, a) in self._table if t == decoy_type)

    def stages(self) -> frozenset[str]:
        return frozenset(e.stage for e in self._table.values())

    def techniques(self, decoy_type: str | None = None) -> frozenset[str]:
        return frozenset(
            t for (dt, _), e in self._table.items() if decoy_type in (None, dt) for t in e.techniques
        )

    def items(self) -> list[tuple[str, str, KBEntry]]:
        return [(t, a, e) for (t, a), e in self._table.items()]


def _entry(where: str, raw: Any) -> KBEntry:
    if not isinstance(raw, dict) or set(raw) != {"severity", "stage", "techniques", "action_class", "native"}:
        raise KnowledgeBaseError(f"{where}: needs exactly severity, stage, techniques, action_class, native")
    sev, stage, techs, klass = raw["severity"], raw["stage"], raw["techniques"], raw["action_class"]
    native = raw["native"]
    if not isinstance(native, str) or not native:
        raise KnowledgeBaseError(f"{where}: native must be a non-empty string")
    if klass not in vocab.ACTION_CLASS_SEVERITY:
        raise KnowledgeBaseError(f"{where}: action_class {klass!r} not in {list(vocab.ACTION_CLASS_SEVERITY)}")
    if vocab.ACTION_CLASS_SEVERITY[klass] != sev:
        raise KnowledgeBaseError(f"{where}: class {klass!r} requires severity {vocab.ACTION_CLASS_SEVERITY[klass]!r}")
    if sev not in KB_SEVERITIES:
        raise KnowledgeBaseError(f"{where}: severity {sev!r} not in {KB_SEVERITIES}")
    if stage not in vocab.STAGES:
        raise KnowledgeBaseError(f"{where}: stage {stage!r} not in closed vocabulary")
    if (
        not isinstance(techs, list)
        or not techs
        or not all(isinstance(t, str) and vocab.BASE_TECHNIQUE_RE.match(t) for t in techs)
    ):
        raise KnowledgeBaseError(f"{where}: techniques must be a non-empty list of base IDs T####")
    return KBEntry(sev, stage, tuple(techs), klass, native)


def load_kb(path: Path = DEFAULT_PATH) -> KnowledgeBase:
    try:
        data = tomllib.loads(path.read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError) as exc:
        raise KnowledgeBaseError(f"cannot read {path}: {exc}") from exc
    unknown = set(data) - set(vocab.DECOY_TYPES)
    if unknown:
        raise KnowledgeBaseError(f"unknown decoy type(s): {sorted(unknown)}")
    table: dict[tuple[str, str], KBEntry] = {}
    for dtype in vocab.DECOY_TYPES:  # totality: every decoy type must define actions
        actions = data.get(dtype)
        if not isinstance(actions, dict) or not actions:
            raise KnowledgeBaseError(f"decoy type {dtype!r} has no actions")
        for action, raw in actions.items():
            table[(dtype, action)] = _entry(f"{dtype}.{action}", raw)
        natives = [table[(dtype, a)].native for a in actions]
        if len(set(natives)) != len(natives):
            raise KnowledgeBaseError(f"decoy type {dtype!r}: duplicate native trigger")
    return KnowledgeBase(table)


@cache
def default_kb() -> KnowledgeBase:
    return load_kb()


def lookup(decoy_type: str, action: str) -> KBEntry | None:
    return default_kb().lookup(decoy_type, action)


def validate_against_kb(event: DecoyAlertEvent, kb: KnowledgeBase | None = None) -> None:
    """The per-decoy closed action set (not expressible in Table II alone) and KB consistency."""
    entry = (kb or default_kb()).lookup(event.decoy_type, event.event_action)
    if entry is None:
        raise SchemaValidationError("event_action", f"{event.event_action!r} unknown for {event.decoy_type!r}")
    if (event.severity, event.kill_chain_stage, event.mitre_techniques) != (
        entry.severity, entry.stage, entry.techniques,
    ):
        raise SchemaValidationError("event_action", "severity/stage/techniques disagree with the knowledge base")
