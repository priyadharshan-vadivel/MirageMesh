"""One message format for every layer (Algorithm 2 step: Format). Uses field values only."""

from __future__ import annotations

import re

from mirage_mesh.schema.event import DecoyAlertEvent

_CTRL = re.compile(r"[\x00-\x1f\x7f]")
MAX_FIELD = 200


def _clean(value: object) -> str:
    return _CTRL.sub("?", str(value))[:MAX_FIELD]


def format_event(event: DecoyAlertEvent) -> str:
    src = _clean(event.source_ip or "-") + (f":{event.source_port}" if event.source_port is not None else "")
    return (
        f"[{event.severity.upper()}] {event.decoy_layer}/{event.decoy_type} {_clean(event.event_action)} "
        f"stage={event.kill_chain_stage or '-'} attack={','.join(event.mitre_techniques) or '-'} "
        f"src={src} user={_clean(event.username or '-')} decoy={_clean(event.decoy_id)} at={event.timestamp}"
    )
