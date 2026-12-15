"""The interface every layer backend implements (section 6.5)."""
from __future__ import annotations

from abc import ABC, abstractmethod


class RotationRefused(RuntimeError):
    """The backend cannot rotate safely right now (e.g. audit rules locked)."""


class LayerBackend(ABC):
    layer: str = ""
    name: str = ""

    def preflight(self) -> None:
        """Raise RotationRefused if a rotation must not start."""

    @abstractmethod
    def prepare(self, profile: dict) -> None:
        """Start the new decoy AND its monitoring beside the old one."""

    @abstractmethod
    def verify(self, profile: dict) -> tuple[bool, dict]:
        """Touch the new decoy as a marked self-test; True only if the alert arrived."""

    @abstractmethod
    def switch(self, new: dict, old: dict | None) -> None:
        """Move traffic/state to the new decoy in one atomic step."""

    @abstractmethod
    def retire(self, decoy_id: str) -> None:
        """Remove a decoy that is no longer active (after its grace period)."""

    @abstractmethod
    def rollback(self, new: dict, old: dict | None) -> None:
        """Undo a failed rotation: old decoy active again, new decoy removed."""

    @abstractmethod
    def current(self) -> str | None:
        """decoy_id that is live right now, as the backend really sees it."""

    @abstractmethod
    def present(self) -> set:
        """decoy_ids that exist in the backend (active, retiring or leftovers)."""

    @abstractmethod
    def monitored(self) -> set:
        """decoy_ids whose monitoring is in place."""
