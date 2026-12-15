"""Evidence capture before a Critical-alert rotation (section 7, Triggers)."""
from __future__ import annotations

import hashlib
import json
import time
from pathlib import Path

from . import schema
from .sinks import read_jsonl
from .state import atomic_write_text


def save_evidence(home: Path, backend_name: str, layer: str, layer_state: dict, event: dict,
                  events_path: Path) -> Path:
    """Copy the attacked profile and related events into evidence/<time>_<layer>_<decoy>/.

    Related events: events for this layer's active or retiring decoys, plus every
    event from the same source IP. Files are private (0600) because the profile
    holds the generated fake secrets the attacker saw.
    """
    active = layer_state["active"]
    decoys = {active["decoy_id"]} | {r["decoy_id"] for r in layer_state["retiring"]} | {event["decoy_id"]}
    attacked = next((p for p in [active] + [r["profile"] for r in layer_state["retiring"]]
                     if p["decoy_id"] == event["decoy_id"]), active)
    related = [e for e in read_jsonl(events_path)
               if e["decoy_id"] in decoys
               or (event.get("source_ip") and e.get("source_ip") == event["source_ip"])]
    if event["event_id"] not in {e["event_id"] for e in related}:
        related.append(event)

    stamp = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
    folder = Path(home) / "evidence" / f"{stamp}_{layer}_{attacked['decoy_id']}_{event['event_id'][:8]}"
    folder.mkdir(parents=True, exist_ok=False)
    folder.chmod(0o700)
    files = {
        "profile.json": json.dumps(attacked, indent=2, sort_keys=True) + "\n",
        "trigger_event.json": json.dumps(event, indent=2, sort_keys=True) + "\n",
        "related_events.jsonl": "".join(json.dumps(e, sort_keys=True) + "\n" for e in related),
    }
    for name, text in files.items():
        atomic_write_text(folder / name, text, 0o600)
    manifest = {
        "captured_at": schema.utc_now(),
        "captured_before_rotation": True,
        "backend": backend_name,
        "layer": layer,
        "attacked_decoy_id": attacked["decoy_id"],
        "trigger_event_id": event["event_id"],
        "related_event_count": len(related),
        "sha256": {n: hashlib.sha256(t.encode()).hexdigest() for n, t in files.items()},
    }
    atomic_write_text(folder / "manifest.json", json.dumps(manifest, indent=2) + "\n", 0o600)
    return folder
