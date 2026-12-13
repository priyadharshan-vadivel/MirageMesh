"""Stand-ins for the Wazuh daemons that the harness replaces (as in the paper's harness).

Builds the alert JSON Wazuh would hand to active response (from the fields DECODED from the log
line, as Wazuh's decoder would), and the AR stdin message. The shape
follows PLAN 11.6 and is CONFIRMED only in T14 against a real Wazuh (docs/known_differences.md #4).
"""

from __future__ import annotations

import json
from collections.abc import Mapping
from typing import Any

from mirage_mesh.evaluation.rule_eval import Match


def make_alert(
    fields: Mapping[str, Any], match: Match, location: str = "/var/log/mirage-mesh/x.jsonl",
    schema_version: str | None = "1.0",
) -> dict[str, object]:
    rule: dict[str, object] = {
        "id": str(match.rule_id), "level": match.level, "description": match.description,
        "groups": list(match.groups),
    }
    if match.mitre:
        rule["mitre"] = {"id": list(match.mitre)}
    return {
        "timestamp": fields.get("timestamp"), "rule": rule, "agent": {"id": "000", "name": "decoyhost"},
        "manager": {"name": "wazuh-server"}, "location": location,
        # Listing 1 layout: schema_version is a sibling of mirage_mesh (Q5), i.e. data.schema_version.
        "data": {"mirage_mesh": dict(fields), **({"schema_version": schema_version} if schema_version else {})},
    }


def make_ar_message(alert: dict[str, object]) -> str:
    return json.dumps({
        "version": 1,
        "origin": {"name": "node01", "module": "wazuh-execd"},
        "command": "add",
        "parameters": {"extra_args": [], "alert": alert, "program": "mirage_mesh_handler"},
    })
