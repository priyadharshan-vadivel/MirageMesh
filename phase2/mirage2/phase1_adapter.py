"""The ONLY module that knows about Phase I.

Phase I code was not available when Phase II was built, so the mapping below is
the identity mapping of the provisional schema [ASSUMPTION]. When joining Phase I
(section 13 of the build manual), edit FIELD_MAP and, if needed, the value maps
here and in schema.py. Nothing else should change.
"""
from __future__ import annotations

from . import schema

# Phase II field name -> Phase I field name
FIELD_MAP = {name: name for name in schema.FIELDS}
_REVERSE = {v: k for k, v in FIELD_MAP.items()}


def to_phase1(event: dict) -> dict:
    """Convert a validated Phase II event into the Phase I field names."""
    schema.check_event(event)
    return {FIELD_MAP[k]: v for k, v in event.items()}


def from_phase1(record: dict) -> dict:
    """Convert a Phase I record into a Phase II event. Unknown names are kept so
    that validation can reject them rather than silently dropping them."""
    return {_REVERSE.get(k, k): v for k, v in record.items()}
