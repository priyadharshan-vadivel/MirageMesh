"""M0: sync sink, pipeline, quarantine and Phase I adapter."""
import json
import threading

import pytest

from mirage2 import phase1_adapter, schema
from mirage2.pipeline import Pipeline
from mirage2.sinks import SyncJsonlSink, read_jsonl


def ev(**kw):
    base = dict(layer="software", event_type="admin_scan", host="node1",
                decoy_id="software-g0001", source_ip="198.51.100.4")
    base.update(kw)
    return schema.make_event(**base)


@pytest.fixture
def pipe(tmp_path):
    return Pipeline(tmp_path / "logs")


def test_sync_sink_appends_one_line_per_record(tmp_path):
    sink = SyncJsonlSink(tmp_path / "a" / "x.jsonl")
    sink.write({"a": 1})
    sink.write({"b": 2})
    assert read_jsonl(tmp_path / "a" / "x.jsonl") == [{"a": 1}, {"b": 2}]


def test_sync_sink_thread_safe(tmp_path):
    sink = SyncJsonlSink(tmp_path / "x.jsonl")
    def worker(n):
        for i in range(50):
            sink.write({"w": n, "i": i})
    ts = [threading.Thread(target=worker, args=(n,)) for n in range(4)]
    [t.start() for t in ts]
    [t.join() for t in ts]
    rows = read_jsonl(tmp_path / "x.jsonl")
    assert len(rows) == 200


def test_read_jsonl_ignores_trailing_partial_line(tmp_path):
    p = tmp_path / "x.jsonl"
    p.write_text('{"a": 1}\n{"b": ')
    assert read_jsonl(p) == [{"a": 1}]


def test_valid_event_is_stored(pipe):
    e = ev()
    r = pipe.process(e)
    assert r.accepted
    stored = read_jsonl(pipe.events_path)
    assert stored == [e]
    assert pipe.stats["accepted"] == 1 and pipe.stats["quarantined"] == 0


@pytest.mark.parametrize("mutate,reason", [
    (lambda e: e.pop("layer"), "missing"),
    (lambda e: e.__setitem__("severity", "low"), "vocabulary"),
    (lambda e: e.__setitem__("generation", 3), "unknown field"),
    (lambda e: e.__setitem__("source_ip", "300.0.0.1"), "source_ip"),
    (lambda e: e.__setitem__("event_type", "honeytoken_access"), "not allowed"),
])
def test_each_kind_of_invalid_event_is_quarantined(pipe, mutate, reason):
    e = ev()
    mutate(e)
    r = pipe.process(e)
    assert not r.accepted
    assert read_jsonl(pipe.events_path) == []
    q = read_jsonl(pipe.quarantine_path)
    assert len(q) == 1
    assert q[0]["raw"] == e
    assert any(reason in err for err in q[0]["errors"])
    assert pipe.stats["quarantined"] == 1


@pytest.mark.parametrize("raw", [None, 42, "not json", ["a"], '{"layer": "data"}'])
def test_non_event_input_quarantined_not_dropped(pipe, raw):
    r = pipe.process(raw)
    assert not r.accepted
    assert len(read_jsonl(pipe.quarantine_path)) == 1


def test_json_string_input_accepted(pipe):
    e = ev()
    assert pipe.process(json.dumps(e)).accepted


def test_quarantine_never_stores_submitted_password(pipe):
    e = ev(event_type="auth_failed")
    e["details"] = {"password": "S3cr3t-Hunter2!", "nested": {"passwd": "AlsoSecret99"}}
    r = pipe.process(e)
    assert not r.accepted
    text = pipe.quarantine_path.read_text()
    assert "S3cr3t-Hunter2!" not in text and "AlsoSecret99" not in text
    assert "[REDACTED len=15]" in text


def test_missing_optional_fields_are_filled_then_stored(pipe):
    raw = {"schema_version": "1.0", "layer": "data", "event_type": "honeytoken_access",
           "severity": "critical", "technique_id": "T1552", "host": "n2",
           "decoy_id": "data-g0002"}
    assert pipe.process(raw).accepted
    (stored,) = read_jsonl(pipe.events_path)
    assert set(stored) == set(schema.FIELDS)


def test_subscribers_receive_valid_events_and_errors_are_isolated(pipe):
    got = []
    pipe.subscribe(lambda e: (_ for _ in ()).throw(RuntimeError("boom")))
    pipe.subscribe(got.append)
    e = ev()
    r = pipe.process(e)
    assert r.accepted and got == [e]
    assert pipe.stats["dispatch_errors"] == 1
    assert len(read_jsonl(pipe.events_path)) == 1  # stored before dispatch


def test_subscribers_not_called_for_invalid(pipe):
    got = []
    pipe.subscribe(got.append)
    pipe.process({"layer": "x"})
    assert got == []


def test_selftest_events_go_to_selftest_log_not_events(pipe):
    e = ev()
    assert pipe.process(e, selftest=True).accepted
    assert read_jsonl(pipe.events_path) == []
    assert read_jsonl(pipe.selftest_path) == [e]


def test_phase1_adapter_roundtrip_is_identity_for_provisional_schema():
    e = ev()
    assert phase1_adapter.to_phase1(e) == e
    assert phase1_adapter.from_phase1(phase1_adapter.to_phase1(e)) == e
    assert set(phase1_adapter.FIELD_MAP) == set(schema.FIELDS)
