"""Exceptions shared by the schema and knowledge-base tiers."""

from __future__ import annotations


class SchemaValidationError(ValueError):
    """A DecoyAlertEvent (or its envelope) violates Table II. ``field`` names the culprit."""

    def __init__(self, field: str, message: str) -> None:
        super().__init__(f"{field}: {message}")
        self.field = field


class KnowledgeBaseError(ValueError):
    """The knowledge base file is malformed or inconsistent with the closed vocabularies."""
