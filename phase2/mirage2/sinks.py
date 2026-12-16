"""Log writers. M0 has the sync writer only (fsync after every record, as in Phase I).

The batched writer is M7.
"""
from __future__ import annotations

import json
import os
import threading
from pathlib import Path


class SyncJsonlSink:
    """Append one JSON object per line and fsync before returning."""

    def __init__(self, path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()

    def write(self, record: dict) -> None:
        line = (json.dumps(record, sort_keys=True, separators=(",", ":")) + "\n").encode()
        with self._lock:
            fd = os.open(self.path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o640)
            try:
                os.write(fd, line)   # one write() call so concurrent appenders never interleave
                os.fsync(fd)
            finally:
                os.close(fd)


def read_jsonl(path) -> list[dict]:
    """Read complete lines. A trailing partial line (writer killed mid-write) is skipped."""
    p = Path(path)
    if not p.exists():
        return []
    out = []
    data = p.read_text()
    lines = data.split("\n")
    if not data.endswith("\n"):
        lines = lines[:-1]  # drop the incomplete tail
    for line in lines:
        if line.strip():
            out.append(json.loads(line))
    return out


def count_lines(path) -> int:
    p = Path(path)
    if not p.exists():
        return 0
    with p.open("rb") as f:
        return sum(1 for line in f if line.endswith(b"\n"))
