"""Closed vocabularies of the DecoyAlertEvent schema (paper Table II, III, IV)."""

from __future__ import annotations

import re
from typing import Final

SCHEMA_VERSION: Final = "1.0"
ENVELOPE_KEY: Final = "mirage_mesh"

LAYERS: Final = ("network", "system", "software", "data")
DECOY_TYPES: Final = ("fake_ssh", "decoy_account", "fake_login", "honeytoken_file")
# Each layer carries exactly one decoy type (Table IV).
LAYER_TO_TYPE: Final = dict(zip(LAYERS, DECOY_TYPES, strict=True))
TYPE_TO_LAYER: Final = {t: layer for layer, t in LAYER_TO_TYPE.items()}

# "low" is valid in the schema (Q4) but has no weight in Eq. 3; metrics.ID rejects it.
SEVERITIES: Final = ("low", "medium", "high", "critical")

# Table III: action classes and the severity each implies.
ACTION_CLASS_SEVERITY: Final = {
    "presence": "medium",
    "credential_submission": "high",
    "auth_success": "critical",
    "command_exec": "critical",
    "honeytoken_read": "critical",
}

# Seven observable stages of the Unified Kill Chain used by the paper (Sec. VI).
STAGES: Final = (
    "reconnaissance",
    "delivery",
    "exploitation",
    "credential_access",
    "discovery",
    "privilege_escalation",
    "collection",
)

# Q7: schema accepts T#### and T####.###; the knowledge base uses base IDs only.
TECHNIQUE_RE: Final = re.compile(r"^T[0-9]{4}(\.[0-9]{3})?$")
BASE_TECHNIQUE_RE: Final = re.compile(r"^T[0-9]{4}$")

# Order of the 13 fields of Table II / Listing 1.
FIELDS: Final = (
    "decoy_id", "decoy_layer", "decoy_type", "event_action", "severity", "kill_chain_stage",
    "mitre_techniques", "source_ip", "source_port", "username", "details", "timestamp",
    "schema_version",
)
