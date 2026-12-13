"""Durable append of validated events (Algorithm 1, step 7).

One compact JSON line per event, appended to the per-decoy log, then flushed and fsynced so the
event survives if the decoy process is killed. No decoy-specific logic: the file name is simply
derived from the event's layer value (data, not a branch).
"""

from __future__ import annotations

import json
import os
import threading
from pathlib import Path

from mirage_mesh.schema.event import DecoyAlertEvent


class Emitter:
    def __init__(self, log_dir: str | Path) -> None:
        self.log_dir = Path(log_dir)
        self._locks: dict[Path, threading.Lock] = {}
        self._guard = threading.Lock()

    def path_for(self, event: DecoyAlertEvent) -> Path:
        return self.log_dir / f"{event.decoy_layer}.jsonl"

    def _lock(self, path: Path) -> threading.Lock:
        with self._guard:
            return self._locks.setdefault(path, threading.Lock())

    def append(self, event: DecoyAlertEvent) -> None:
        event.validate()  # never persist an invalid event
        line = json.dumps(event.to_envelope(), separators=(",", ":"), sort_keys=True) + "\n"
        path = self.path_for(event)
        self.log_dir.mkdir(mode=0o750, parents=True, exist_ok=True)
        with self._lock(path), open(path, "a", encoding="utf-8", newline="\n") as fh:
            fh.write(line)
            fh.flush()
            os.fsync(fh.fileno())
