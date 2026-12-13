"""Stand-ins for the Wazuh daemons that the harness replaces (as in the paper's harness).

Builds the alert JSON Wazuh would hand to active response, and the AR stdin message. The shape
follows PLAN 11.6 and is CONFIRMED only in T14 against a real Wazuh (docs/known_differences.md #4).
"""

from __future__ import annotations

import json

from mirage_mesh.evaluation.rule_eval import Match
from mirage_mesh.schema.event import DecoyAlertEvent


def make_alert(
    event: DecoyAlertEvent, match: Match, location: str = "/var/log/mirage-mesh/x.jsonl"
) -> dict[str, object]:
    rule: dict[str, object] = {
        "id": str(match.rule_id), "level": match.level, "description": match.description,
        "groups": list(match.groups),
    }
    if match.mitre:
        rule["mitre"] = {"id": list(match.mitre)}
    return {
        "timestamp": event.timestamp, "rule": rule, "agent": {"id": "000", "name": "decoyhost"},
        "manager": {"name": "wazuh-server"}, "location": location,
        "data": {"mirage_mesh": event.to_fields()},
    }


def make_ar_message(alert: dict[str, object]) -> str:
    return json.dumps({
        "version": 1,
        "origin": {"name": "node01", "module": "wazuh-execd"},
        "command": "add",
        "parameters": {"extra_args": [], "alert": alert, "program": "mirage_mesh_handler"},
    })
