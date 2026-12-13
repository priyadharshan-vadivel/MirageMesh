"""Adapter interface and the single shared normalisation path (paper Algorithm 1).

Everything decoy-specific lives in Adapter subclasses (parse, pick the action, extract context).
``normalize`` itself never looks at the decoy layer or type: it only passes them through as data.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any, Protocol, TypedDict

from mirage_mesh.kb.loader import KnowledgeBase, default_kb
from mirage_mesh.schema.event import DecoyAlertEvent
from mirage_mesh.schema.vocab import TYPE_TO_LAYER


class Context(TypedDict, total=False):
    """ExtractContext_d output: the decoy-specific optional fields of the event."""

    source_ip: str
    source_port: int
    username: str
    details: dict[str, Any]


class Sink(Protocol):
    def append(self, event: DecoyAlertEvent) -> None: ...


class Adapter(ABC):
    decoy_id: str
    decoy_type: str  # one of vocab.DECOY_TYPES; the layer follows from it
    kb: KnowledgeBase | None = None  # None -> the default knowledge base

    def action_for_native(self, native: str) -> str | None:
        """Resolve a native trigger key to an action through the KB (no action names in adapters)."""
        return (self.kb or default_kb()).action_for(self.decoy_type, native)

    @abstractmethod
    def parse_native(self, raw: object) -> Any | None:
        """Parse_d(r). Return None for unparseable input; never raise on bad input."""

    @abstractmethod
    def action_of(self, parsed: Any) -> str | None:
        """Map the parsed observation to a candidate action name (None if not recognisable)."""

    @abstractmethod
    def extract_context(self, parsed: Any) -> Context:
        """ExtractContext_d."""


def normalize(
    adapter: Adapter, raw: object, emitter: Sink | None = None, kb: KnowledgeBase | None = None
) -> DecoyAlertEvent | None:
    """Algorithm 1. Returns the emitted event, or None when ``raw`` is discarded.

    Raises SchemaValidationError for an invalid event, before anything is written.
    """
    parsed = adapter.parse_native(raw)  # 1. parse
    if parsed is None:
        return None
    action = adapter.action_of(parsed)
    entry = (kb or adapter.kb or default_kb()).lookup(adapter.decoy_type, action) if action else None  # 2. domain(M_d)
    if action is None or entry is None:
        return None  # discard: no event
    ctx = adapter.extract_context(parsed)  # 4. context
    event = DecoyAlertEvent(  # 5-6. build; construction validates
        decoy_id=adapter.decoy_id,
        decoy_layer=TYPE_TO_LAYER.get(adapter.decoy_type, adapter.decoy_type),
        decoy_type=adapter.decoy_type,
        event_action=action,
        severity=entry.severity,
        kill_chain_stage=entry.stage,
        mitre_techniques=entry.techniques,
        **ctx,
    )
    if emitter is not None:
        emitter.append(event)  # 7. append + fsync
    return event  # 8
