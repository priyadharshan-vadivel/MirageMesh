"""Inject native observations through each layer's real entry point (shared by tests and harness).

network/system -> adapter + normalize(); software -> the Flask app via its test client (HTTP routing
and the in-process adapter); data -> AuditGrouper + adapter. The chosen ``sink`` is whatever
normalize() should append to; events produced are also collected so callers can inspect them.
"""

from __future__ import annotations

from typing import Any

from mirage_mesh.adapters.base import Sink, normalize
from mirage_mesh.adapters.data_auditd import AuditGrouper, DataAuditdAdapter
from mirage_mesh.adapters.network_cowrie import CowrieAdapter
from mirage_mesh.adapters.system_authlog import AuthLogAdapter
from mirage_mesh.decoys.fake_admin.app import create_app
from mirage_mesh.schema.event import DecoyAlertEvent


class _Tap:
    def __init__(self, inner: Sink | None) -> None:
        self.inner = inner
        self.events: list[DecoyAlertEvent] = []

    def append(self, event: DecoyAlertEvent) -> None:
        self.events.append(event)
        if self.inner is not None:
            self.inner.append(event)


class ChainDriver:
    def __init__(
        self, sink: Sink | None = None, account: str = "backup-admin", watch_key: str = "mirage_honeytoken"
    ) -> None:
        """``sink=None`` collects events without persisting them (the harness persists them itself)."""
        self.tap = _Tap(sink)
        self.network = CowrieAdapter()
        self.system = AuthLogAdapter(account=account)
        self.data = DataAuditdAdapter(watch_key=watch_key)
        self.client = create_app(self.tap).test_client()

    def inject(self, layer: str, raw: Any) -> list[DecoyAlertEvent]:
        """Feed one native observation; return the events it produced (normally 0 or 1)."""
        self.tap.events = []
        if layer == "software":
            self.client.open(
                raw["path"], method=raw["method"], data=raw.get("form") or None,
                environ_overrides={"REMOTE_ADDR": raw["remote_addr"], "REMOTE_PORT": str(raw["remote_port"])},
            )
        elif layer == "data":
            grouper = AuditGrouper()
            blocks = [b for line in raw for b in grouper.feed(line)] + grouper.flush()
            for block in blocks:
                normalize(self.data, block, self.tap)
        else:
            normalize(self.network if layer == "network" else self.system, raw, self.tap)
        return list(self.tap.events)
