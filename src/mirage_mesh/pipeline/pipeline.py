"""AlertPipeline (paper Algorithm 2): ParseAlert -> Validate -> Format -> Log -> Notify.

Decoy-agnostic: never branches on layer or type. Fails closed: anything that does not parse into a
valid, knowledge-base-consistent event is dropped and logged. A notifier exception is logged and
yields ``notified=False``; it never stops the pipeline. Alert content is data only: it is never
passed to a shell, ``eval`` or a format string.
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable, Sequence
from dataclasses import dataclass

from mirage_mesh.kb.loader import KnowledgeBase, validate_against_kb
from mirage_mesh.pipeline.formatter import format_event
from mirage_mesh.pipeline.notifiers.base import Notifier
from mirage_mesh.schema.errors import SchemaValidationError
from mirage_mesh.schema.event import DecoyAlertEvent

MAX_MESSAGE = 1_000_000


@dataclass(frozen=True)
class Result:
    event: DecoyAlertEvent | None
    message: str | None
    notified: bool
    reason: str | None = None  # why the input was dropped


_PORT = re.compile(r"[0-9]{1,5}")

def _short(value: object) -> str:
    return repr(value)[:160]


class AlertPipeline:
    def __init__(
        self,
        notifiers: Sequence[Notifier] = (),
        log: Callable[[str], None] | None = None,
        kb: KnowledgeBase | None = None,
    ) -> None:
        self.notifiers = list(notifiers)
        self._log = log or (lambda line: None)
        self.kb = kb

    def _safe_log(self, line: str) -> None:
        try:
            self._log(line)
        except Exception:  # logging must never break the response path
            pass

    def _drop(self, reason: str, raw: object) -> Result:
        self._safe_log(f"DROP reason={reason} input={_short(raw)}")
        return Result(None, None, False, reason)

    @staticmethod
    def parse_alert(message: str | bytes) -> object:
        """Extract the Listing 1 envelope (``data.mirage_mesh`` + sibling ``data.schema_version``)."""
        if len(message) > MAX_MESSAGE:
            raise ValueError("message too large")
        doc = json.loads(message)
        if not isinstance(doc, dict) or doc.get("command") != "add":
            raise ValueError("not an active-response add message")
        data = doc["parameters"]["alert"]["data"]
        fields = data["mirage_mesh"]
        # Wazuh's JSON decoder stringifies integers (known_differences.md #3, seen live in T15): turn a
        # decimal-string source_port back into an int here, at the SIEM boundary. Anything else is left for
        # schema validation to reject, so the handler still fails closed.
        port = fields.get("source_port") if isinstance(fields, dict) else None
        if isinstance(port, str) and _PORT.fullmatch(port):
            fields = {**fields, "source_port": int(port)}
        env = {"mirage_mesh": fields}
        if "schema_version" in data:
            env["schema_version"] = data["schema_version"]
        return env

    def parse_and_validate(self, message: str | bytes) -> DecoyAlertEvent | Result:
        """Algorithm 2: ParseAlert + Validate. Returns the event, or the (dropped) Result."""
        try:
            fields = self.parse_alert(message)  # the envelope
        except (ValueError, KeyError, TypeError, RecursionError) as exc:
            return self._drop(f"unparseable ({type(exc).__name__})", message)
        try:
            event = DecoyAlertEvent.from_envelope(fields)
            validate_against_kb(event, self.kb)
        except SchemaValidationError as exc:
            return self._drop(f"invalid ({exc})", fields)
        return event

    def deliver(self, event: DecoyAlertEvent) -> Result:
        """Algorithm 2: Format + Log + Notify (notifier failures isolated)."""
        text = format_event(event)
        self._safe_log(f"ALERT {text}")
        notified = bool(self.notifiers)
        for n in self.notifiers:
            try:
                n.notify(event, text)
            except Exception as exc:  # isolate notifier failures (Alg. 2)
                notified = False
                self._safe_log(f"NOTIFY_FAILED notifier={type(n).__name__} error={_short(exc)}")
        return Result(event, text, notified)

    def handle(self, message: str | bytes) -> Result:
        try:
            parsed = self.parse_and_validate(message)
            return parsed if isinstance(parsed, Result) else self.deliver(parsed)
        except Exception as exc:  # fail closed on anything unforeseen
            return self._drop(f"internal ({type(exc).__name__})", message)
