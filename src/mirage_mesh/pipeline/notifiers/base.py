"""Notifier interface. ``notify`` may raise; the pipeline isolates the failure."""

from __future__ import annotations

from typing import Protocol

from mirage_mesh.schema.event import DecoyAlertEvent


class Notifier(Protocol):
    def notify(self, event: DecoyAlertEvent, message: str) -> None: ...
