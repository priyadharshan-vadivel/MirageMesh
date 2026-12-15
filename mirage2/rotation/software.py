"""L3 software: route metadata for the Flask decoy (the app itself is mirage2/web.py)."""
from __future__ import annotations

from .. import schema


def route_meta(profile: dict) -> dict:
    return {"decoy_id": profile["decoy_id"], "template": profile["template"], "title": profile["title"]}


def sample_event(profile: dict, host: str) -> dict:
    return schema.make_event(
        layer="software", event_type="admin_scan", host=host, decoy_id=profile["decoy_id"],
        source_ip="127.0.0.1", details={"sample": True, "route": profile["route"]})
