"""M0: DecoyAlertEvent schema (provisional 13-field version, section 6.1)."""
import uuid

import pytest

from mirage2 import schema
from mirage2.schema import SchemaError, make_event, normalize_event, validate_event


def valid(layer="software", event_type="admin_scan", **kw):
    return make_event(layer=layer, event_type=event_type, host="node1",
                      decoy_id=schema.decoy_id(layer, 7), **kw)


# one valid (layer, event_type) pair per row of table 6.2, covering every layer
VALID_PAIRS = [
    ("network", "probe"), ("network", "auth_failed"), ("network", "brute_force"),
    ("network", "file_download"), ("network", "decoy_login"), ("network", "shell_command"),
    ("system", "auth_failed"), ("system", "brute_force"), ("system", "decoy_login"),
    ("system", "privilege_attempt"),
    ("software", "auth_failed"), ("software", "brute_force"), ("software", "admin_scan"),
    ("data", "brute_force"), ("data", "honeytoken_access"),
]


def test_exactly_13_fields_and_5_mandatory():
    assert len(schema.FIELDS) == 13
    assert schema.MANDATORY == ("schema_version", "layer", "event_type", "severity", "technique_id")
    assert schema.SCHEMA_VERSION == "1.0"


@pytest.mark.parametrize("layer,event_type", VALID_PAIRS)
def test_valid_event_every_layer(layer, event_type):
    ev = valid(layer, event_type, source_ip="203.0.113.7", username="root")
    assert validate_event(ev) == []
    assert set(ev) == set(schema.FIELDS)
    row = schema.EVENT_TYPES[event_type]
    assert ev["severity"] == row.severity
    assert ev["technique_id"] == row.technique
    uuid.UUID(ev["event_id"], version=4)
    assert ev["timestamp"].endswith("Z")


@pytest.mark.parametrize("layer", schema.LAYERS)
@pytest.mark.parametrize("field", schema.MANDATORY)
def test_missing_mandatory_field_rejected(layer, field):
    et = {"network": "probe", "system": "auth_failed", "software": "admin_scan",
          "data": "honeytoken_access"}[layer]
    ev = valid(layer, et)
    del ev[field]
    errors = validate_event(ev)
    assert any(field in e for e in errors)


@pytest.mark.parametrize("layer", schema.LAYERS)
def test_extra_14th_field_rejected(layer):
    et = {"network": "probe", "system": "auth_failed", "software": "admin_scan",
          "data": "honeytoken_access"}[layer]
    ev = valid(layer, et)
    ev["generation"] = 8
    assert len(ev) == 14
    assert any("unknown field" in e for e in validate_event(ev))


@pytest.mark.parametrize("field,value", [
    ("schema_version", "2.0"), ("layer", "kernel"), ("event_type", "port_scan"),
    ("severity", "low"), ("technique_id", "T9999"),
])
@pytest.mark.parametrize("layer", schema.LAYERS)
def test_wrong_vocabulary_rejected(layer, field, value):
    et = {"network": "probe", "system": "auth_failed", "software": "admin_scan",
          "data": "honeytoken_access"}[layer]
    ev = valid(layer, et)
    ev[field] = value
    assert validate_event(ev), f"{field}={value} should be rejected"


@pytest.mark.parametrize("layer,event_type", [
    ("data", "probe"), ("software", "shell_command"), ("network", "honeytoken_access"),
    ("system", "admin_scan"),
])
def test_event_type_not_allowed_on_layer(layer, event_type):
    ev = valid("network", "probe")
    ev["layer"], ev["event_type"] = layer, event_type
    row = schema.EVENT_TYPES[event_type]
    ev["severity"], ev["technique_id"] = row.severity, row.technique
    assert any("not allowed on layer" in e for e in validate_event(ev))


def test_severity_and_technique_must_match_table():
    ev = valid("data", "honeytoken_access")
    ev["severity"] = "medium"
    assert validate_event(ev)
    ev = valid("data", "honeytoken_access")
    ev["technique_id"] = "T1110"
    assert validate_event(ev)


@pytest.mark.parametrize("field,value", [
    ("event_id", "not-a-uuid"), ("event_id", str(uuid.uuid1())),
    ("timestamp", "yesterday"), ("timestamp", "2026-12-15T10:00:00"),  # no timezone
    ("host", ""), ("host", 5), ("decoy_id", "software-7"), ("decoy_id", "data-g0007"),
    ("source_ip", "999.1.1.1"), ("username", 12), ("details", "x"), ("kill_chain_stage", ""),
])
def test_bad_optional_field_values(field, value):
    ev = valid("software", "admin_scan")
    ev[field] = value
    assert validate_event(ev), f"{field}={value!r} should be rejected"


def test_null_source_ip_and_username_allowed():
    ev = valid("data", "honeytoken_access", source_ip=None, username=None)
    assert validate_event(ev) == []


def test_ipv6_source_ip_allowed():
    assert validate_event(valid(source_ip="2001:db8::1")) == []


@pytest.mark.parametrize("details", [
    {"password": "hunter2"}, {"nested": {"Passwd": "x"}}, {"form": [{"pwd": "y"}]},
])
def test_password_in_details_rejected(details):
    ev = valid("software", "auth_failed")
    ev["details"] = details
    assert any("password" in e for e in validate_event(ev))


def test_password_length_is_allowed():
    ev = valid("software", "auth_failed", details={"password_length": 9})
    assert validate_event(ev) == []


def test_not_a_dict_rejected():
    assert validate_event(["layer", "software"])
    assert validate_event(None)


def test_make_event_raises_on_invalid():
    with pytest.raises(SchemaError):
        make_event(layer="data", event_type="probe", host="h", decoy_id="data-g0001")


def test_normalize_fills_optional_fields_only():
    raw = {"schema_version": "1.0", "layer": "software", "event_type": "admin_scan",
           "severity": "high", "technique_id": "T1595", "host": "node1",
           "decoy_id": "software-g0001"}
    ev = normalize_event(raw)
    assert set(ev) == set(schema.FIELDS)
    assert ev["source_ip"] is None and ev["details"] == {}
    uuid.UUID(ev["event_id"], version=4)
    assert ev["kill_chain_stage"] == schema.EVENT_TYPES["admin_scan"].stage
    assert "event_id" not in raw  # input not mutated


def test_normalize_does_not_fill_mandatory():
    with pytest.raises(SchemaError):
        normalize_event({"layer": "software"})


def test_decoy_id_helpers():
    assert schema.decoy_id("software", 7) == "software-g0007"
    assert schema.parse_decoy_id("data-g0012") == ("data", 12)
    with pytest.raises(ValueError):
        schema.parse_decoy_id("data-7")
