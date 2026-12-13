import json
from pathlib import Path

import jsonschema
import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from mirage_mesh.schema import vocab
from mirage_mesh.schema.errors import SchemaValidationError
from mirage_mesh.schema.event import DecoyAlertEvent

SCHEMA = json.loads(
    (Path(__file__).parents[2] / "src/mirage_mesh/schema/decoy_alert_event.schema.json").read_text()
)

# The paper's Listing 1, verbatim: "schema_version" sits OUTSIDE the "mirage_mesh" object, while
# Table II counts it as the 13th field. Decision Q5 (reopened): we emit exactly this layout; the
# earlier inside layout is still accepted as input.
LISTING1_PAPER = {
    "mirage_mesh": {
        "decoy_id": "network-ssh-cowrie-01", "decoy_layer": "network", "decoy_type": "fake_ssh",
        "event_action": "ssh_login_failed", "severity": "high", "kill_chain_stage": "credential_access",
        "mitre_techniques": ["T1110"], "source_ip": "198.51.100.23", "source_port": 51202,
        "username": "root", "timestamp": "2026-11-04T09:14:02.511Z",
        "details": {"session": "a1", "username": "root"},
    },
    "schema_version": "1.0",
}
LISTING1_INSIDE = {"mirage_mesh": {**LISTING1_PAPER["mirage_mesh"], "schema_version": "1.0"}}  # legacy layout
BASE = dict(decoy_id="d", decoy_layer="network", decoy_type="fake_ssh", event_action="a", severity="high")


def test_listing1_roundtrips_exactly() -> None:
    ev = DecoyAlertEvent.from_envelope(LISTING1_PAPER)
    out = ev.to_envelope()
    assert out == LISTING1_PAPER  # golden: identical to the paper's Listing 1
    assert set(out) == {"mirage_mesh", "schema_version"}
    assert set(out["mirage_mesh"]) == set(vocab.FIELDS) - {"schema_version"}  # 12 inside + 1 outside = 13
    assert len(vocab.FIELDS) == 13
    assert DecoyAlertEvent.from_envelope(out) == ev
    assert list(ev.to_fields()) == list(vocab.FIELDS)
    assert jsonschema.Draft202012Validator(SCHEMA).is_valid(out)


def test_legacy_inside_layout_still_read_and_normalised() -> None:
    ev = DecoyAlertEvent.from_envelope(LISTING1_INSIDE)
    assert ev == DecoyAlertEvent.from_envelope(LISTING1_PAPER)
    assert ev.to_envelope() == LISTING1_PAPER  # normalised to the paper's layout


def test_schema_version_conflict_rejected() -> None:
    bad = {"mirage_mesh": {**LISTING1_INSIDE["mirage_mesh"]}, "schema_version": "2.0"}
    with pytest.raises(SchemaValidationError):
        DecoyAlertEvent.from_envelope(bad)


def test_defaults_filled() -> None:
    ev = DecoyAlertEvent(**BASE)
    assert ev.schema_version == "1.0"
    assert ev.timestamp.endswith("Z")
    assert DecoyAlertEvent.from_envelope(ev.to_envelope()) == ev


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("decoy_layer", "cloud"), ("decoy_type", "decoy_account"), ("severity", "urgent"),
        ("kill_chain_stage", "weaponization"), ("mitre_techniques", ["1110"]),
        ("mitre_techniques", ["T11100"]), ("source_port", -1), ("source_port", 65536),
        ("source_port", True), ("source_port", "22"), ("decoy_id", ""), ("details", []),
        ("timestamp", "yesterday"), ("schema_version", "2.0"), ("username", 5),
    ],
)
def test_invalid_values_rejected_naming_field(field: str, value: object) -> None:
    with pytest.raises(SchemaValidationError) as exc:
        DecoyAlertEvent(**{**BASE, field: value})
    assert exc.value.field == field


@pytest.mark.parametrize("port", [0, 65535])
def test_port_bounds_accepted(port: int) -> None:
    assert DecoyAlertEvent(**BASE, source_port=port).source_port == port


def test_low_and_subtechniques_accepted() -> None:
    ev = DecoyAlertEvent(**{**BASE, "severity": "low"}, mitre_techniques=("T1548.003",))
    assert ev.severity == "low"


def test_envelope_errors() -> None:
    for bad in ({}, {"mirage_mesh": []}, {"mirage_mesh": {**BASE, "extra": 1}}, {"mirage_mesh": {"decoy_id": "x"}}):
        with pytest.raises(SchemaValidationError):
            DecoyAlertEvent.from_envelope(bad)


_ok = st.fixed_dictionaries({}, optional={
    "decoy_id": st.sampled_from(["", "x"]),
    "decoy_layer": st.sampled_from([*vocab.LAYERS, "bogus"]),
    "decoy_type": st.sampled_from([*vocab.DECOY_TYPES, "bogus"]),
    "event_action": st.sampled_from(["", "act"]),
    "severity": st.sampled_from([*vocab.SEVERITIES, "bogus"]),
    "kill_chain_stage": st.sampled_from([*vocab.STAGES, "bogus"]),
    "mitre_techniques": st.lists(st.sampled_from(["T1110", "T1548.003", "T11", "x"]), max_size=3),
    "source_port": st.sampled_from([0, 22, 65535, 65536, -1]),
    "details": st.sampled_from([{}, {"k": 1}]),
    "timestamp": st.sampled_from(["2026-12-13T10:00:00Z", "2026-12-13T10:00:00.5+00:00"]),
})


@settings(max_examples=300, deadline=None)
@given(extra=_ok)
def test_json_schema_and_python_validator_agree(extra: dict[str, object]) -> None:
    data = {**BASE, **extra}
    try:
        DecoyAlertEvent.from_envelope({"mirage_mesh": data})
        py_ok = True
    except SchemaValidationError:
        py_ok = False
    assert py_ok == jsonschema.Draft202012Validator(SCHEMA).is_valid({"mirage_mesh": data})
