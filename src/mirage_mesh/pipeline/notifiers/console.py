from __future__ import annotations

import sys
from typing import TextIO

from mirage_mesh.schema.event import DecoyAlertEvent


class ConsoleNotifier:
    def __init__(self, stream: TextIO | None = None) -> None:
        self.stream = stream

    def notify(self, event: DecoyAlertEvent, message: str) -> None:
        out = self.stream or sys.stdout
        out.write(message + "\n")
        out.flush()
