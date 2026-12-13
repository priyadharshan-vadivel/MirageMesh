"""Tailer entry points (FR-S2): follow one native log and feed it through ``normalize``.

Usage: ``python -m mirage_mesh.adapters.run {network|system|data} --config FILE [--once]``.
The kind only selects which adapter and log file to build here; ``normalize`` itself is unchanged.
A line that fails schema validation is dropped and counted; the tailer never dies on bad input.
"""

from __future__ import annotations

import argparse
import sys
import time
from collections.abc import Callable
from pathlib import Path

from mirage_mesh.adapters.base import Adapter, Sink, normalize
from mirage_mesh.adapters.data_auditd import AuditGrouper, DataAuditdAdapter
from mirage_mesh.adapters.network_cowrie import CowrieAdapter
from mirage_mesh.adapters.system_authlog import AuthLogAdapter
from mirage_mesh.adapters.tail import Follower
from mirage_mesh.config import Settings, load_settings
from mirage_mesh.emitter import Emitter
from mirage_mesh.schema.errors import SchemaValidationError

KINDS = ("network", "system", "data")


def build(kind: str, s: Settings) -> tuple[Adapter, Path]:
    if kind == "network":
        return CowrieAdapter(s.network_decoy_id), Path(s.cowrie_log)
    if kind == "system":
        return AuthLogAdapter(s.system_decoy_id, s.account), Path(s.auth_log)
    if kind == "data":
        return DataAuditdAdapter(s.data_decoy_id, s.watch_key), Path(s.audit_log)
    raise ValueError(f"unknown kind {kind!r}")


class Tailer:
    """One followed log. ``step()`` is one poll cycle; returns (lines read, events emitted)."""

    def __init__(self, kind: str, s: Settings, sink: Sink | None = None) -> None:
        self.adapter, log = build(kind, s)
        self.follower = Follower(log, s.state_dir / f"{kind}.offset")
        self.sink: Sink = sink or Emitter(s.log_dir)
        self.grouper = AuditGrouper() if kind == "data" else None
        self.dropped = 0
        self._idle = 0

    def _emit(self, raw: str) -> int:
        try:
            return 1 if normalize(self.adapter, raw, self.sink) is not None else 0
        except SchemaValidationError:
            self.dropped += 1
            return 0

    def step(self) -> tuple[int, int]:
        lines = self.follower.poll()
        emitted = 0
        for line in lines:
            units = self.grouper.feed(line) if self.grouper else [line]
            emitted += sum(self._emit(u) for u in units)
        if self.grouper:  # audit groups normally end on EOE; flush strays after a quiet spell
            self._idle = 0 if lines else self._idle + 1
            if self._idle >= 3:
                emitted += sum(self._emit(u) for u in self.grouper.flush())
        self.follower.commit()
        return len(lines), emitted


def main(argv: list[str] | None = None, sleep: Callable[[float], None] = time.sleep) -> int:
    ap = argparse.ArgumentParser(prog="mirage_mesh.adapters.run")
    ap.add_argument("kind", choices=KINDS)
    ap.add_argument("--config", required=True)
    ap.add_argument("--once", action="store_true", help="one poll cycle then exit (tests)")
    ap.add_argument("--interval", type=float, default=0.2)
    a = ap.parse_args(argv)
    tailer = Tailer(a.kind, load_settings(a.config))
    while True:
        tailer.step()
        if a.once:
            return 0
        sleep(a.interval)


if __name__ == "__main__":
    sys.exit(main())
