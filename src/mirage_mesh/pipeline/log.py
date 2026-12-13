"""Orchestration log: one line per pipeline decision (accepted or dropped)."""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path


class OrchestrationLog:
    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)

    def __call__(self, line: str) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        stamp = datetime.now(UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z")
        with open(self.path, "a", encoding="utf-8", newline="\n") as fh:
            fh.write(f"{stamp} {line}\n")
