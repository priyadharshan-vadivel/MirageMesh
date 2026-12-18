from pathlib import Path

import pytest

from mirage_mesh.adapters.base import normalize
from mirage_mesh.adapters.data_auditd import AuditGrouper, DataAuditdAdapter, parse_record

S = Path(__file__).parents[2] / "corpora" / "samples" / "auditd" / "reference"


def text(name: str) -> str:
    return (S / name).read_text(encoding="utf-8")


def test_honeytoken_read_is_critical_file_read() -> None:
    ev = normalize(DataAuditdAdapter(), text("honeytoken_read.log"))
    assert ev is not None
    assert (ev.event_action, ev.severity, ev.decoy_layer, ev.kill_chain_stage) == (
        "file_read", "critical", "data", "collection")
    assert ev.mitre_techniques == ("T1552",)
    assert ev.details["path"] == "/opt/backup/.aws/credentials" and ev.details["exe"] == "/usr/bin/cat"
    assert ev.details["audit_serial"] == "4321"


def test_uid_auid_euid_kept_apart() -> None:
    ev = normalize(DataAuditdAdapter(), text("honeytoken_read.log"))
    assert ev is not None and (ev.details["auid"], ev.details["uid"], ev.details["euid"]) == (1000, 1001, 1002)
    ev2 = normalize(DataAuditdAdapter(), text("all_ids_differ.log"))
    assert ev2 is not None
    assert (ev2.details["auid"], ev2.details["uid"], ev2.details["euid"]) == (1000, 1001, 1002)
    assert ev2.details["comm"] == "python3 uid=7"  # quoted text did not inject a uid


def test_other_keys_ignored_and_spoofing_fails() -> None:
    assert normalize(DataAuditdAdapter(), text("other_key.log")) is None
    assert normalize(DataAuditdAdapter(), text("spoof_attempt.log")) is None


def test_custom_watch_key() -> None:
    assert normalize(DataAuditdAdapter(watch_key="other_watch"), text("spoof_attempt.log")) is not None
    assert normalize(DataAuditdAdapter(watch_key="x"), text("honeytoken_read.log")) is None


def test_interleaved_records_are_grouped_by_serial() -> None:
    g = AuditGrouper()
    groups = [blk for ln in text("interleaved.log").splitlines() for blk in g.feed(ln)] + g.flush()
    assert len(groups) == 2
    events = [normalize(DataAuditdAdapter(), blk) for blk in groups]
    hits = [e for e in events if e]
    assert len(hits) == 1 and hits[0].details["path"] == "/opt/backup/.aws/credentials"
    assert (hits[0].details["auid"], hits[0].details["uid"], hits[0].details["euid"]) == (1000, 0, 0)


def test_records_split_across_feed_calls_and_flush() -> None:
    g = AuditGrouper()
    lines = text("honeytoken_read.log").splitlines()
    assert all(g.feed(ln) == [] for ln in lines)  # no EOE: nothing complete yet
    (blk,) = g.flush()
    assert normalize(DataAuditdAdapter(), blk) is not None


def test_grouper_bounds_pending() -> None:
    g = AuditGrouper(max_pending=2)
    out = [b for i in range(5) for b in g.feed(f"type=CWD msg=audit(1.0:{i}): cwd=\"/\"")]
    assert len(out) == 3 and len(g.flush()) == 2


def test_partial_group_without_syscall_is_ignored() -> None:
    ln = [x for x in text("honeytoken_read.log").splitlines() if "type=PATH" in x]
    assert normalize(DataAuditdAdapter(), ln) is None


def test_parse_record() -> None:
    assert parse_record("nonsense") is None
    t, serial, f = parse_record('type=SYSCALL msg=audit(1.5:9): auid=1 uid=2 comm="a b" key="k"') or ("", "", {})
    assert (t, serial, f["auid"], f["uid"], f["comm"], f["key"]) == ("SYSCALL", "9", "1", "2", "a b", "k")


@pytest.mark.parametrize("raw", [None, 3, b"\xff", "", "x" * 100000, ["a", 1]])
def test_garbage_never_raises(raw: object) -> None:
    assert normalize(DataAuditdAdapter(), raw) is None
