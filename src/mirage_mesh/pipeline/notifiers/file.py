from __future__ import annotations

from pathlib import Path

from mirage_mesh.schema.event import DecoyAlertEvent


class FileNotifier:
    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)

    def notify(self, event: DecoyAlertEvent, message: str) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with open(self.path, "a", encoding="utf-8", newline="\n") as fh:
            fh.write(message + "\n")
