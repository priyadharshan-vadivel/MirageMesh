"""Processing pipeline: validate -> store -> dispatch, with quarantine.

Fail-closed (section 6.3): an invalid event is never processed, never dropped:
it is written to quarantine.jsonl and counted.
"""
from __future__ import annotations

import json
import threading
from dataclasses import dataclass, field
from pathlib import Path

from . import schema
from .sinks import SyncJsonlSink

_SECRET_HINTS = ("passw", "passwd", "pwd", "secret_input")


def redact_secrets(obj):
    """Copy of obj with any password-like value replaced by its length."""
    if isinstance(obj, dict):
        out = {}
        for k, v in obj.items():
            if (isinstance(k, str) and any(h in k.lower() for h in _SECRET_HINTS)
                    and not k.lower().endswith("_length")):
                out[k] = f"[REDACTED len={len(v)}]" if isinstance(v, str) else "[REDACTED]"
            else:
                out[k] = redact_secrets(v)
        return out
    if isinstance(obj, list):
        return [redact_secrets(v) for v in obj]
    return obj


@dataclass
class Result:
    accepted: bool
    event: dict | None = None
    errors: list = field(default_factory=list)


class Pipeline:
    def __init__(self, log_dir, sink_factory=SyncJsonlSink, host=None):
        self.log_dir = Path(log_dir)
        self.events_path = self.log_dir / "events.jsonl"
        self.quarantine_path = self.log_dir / "quarantine.jsonl"
        self.selftest_path = self.log_dir / "selftest.jsonl"
        self._events = sink_factory(self.events_path)
        self._quarantine = sink_factory(self.quarantine_path)
        self._selftest = sink_factory(self.selftest_path)
        self._subscribers = []
        self._lock = threading.Lock()
        self.stats = {"accepted": 0, "quarantined": 0, "selftest": 0, "dispatch_errors": 0}

    def subscribe(self, fn) -> None:
        self._subscribers.append(fn)

    def _bump(self, key):
        with self._lock:
            self.stats[key] += 1

    def process(self, raw, *, selftest: bool = False) -> Result:
        """Validate and store one event. `raw` may be a dict or a JSON string."""
        candidate = raw
        if isinstance(raw, (str, bytes)):
            try:
                candidate = json.loads(raw)
            except ValueError as exc:
                return self._quarantine_it(raw, [f"not valid JSON: {exc}"])
        try:
            event = schema.normalize_event(candidate)
        except schema.SchemaError as exc:
            return self._quarantine_it(candidate, exc.errors)

        if selftest:
            # self-tests made by the rotation service are kept apart from attacker events
            self._selftest.write(event)
            self._bump("selftest")
            return Result(True, event)

        self._events.write(event)          # store first, then dispatch
        self._bump("accepted")
        for fn in list(self._subscribers):
            try:
                fn(event)
            except Exception:              # a broken subscriber must not lose the event
                self._bump("dispatch_errors")
        return Result(True, event)

    def _quarantine_it(self, raw, errors) -> Result:
        self._quarantine.write({
            "received_at": schema.utc_now(),
            "errors": list(errors),
            "raw": redact_secrets(raw),
        })
        self._bump("quarantined")
        return Result(False, None, list(errors))
