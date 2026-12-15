"""M3: Critical-alert trigger with evidence, per-layer cooldown and merging."""
import json

import pytest

from mirage2 import schema
from mirage2.collector import Collector
from mirage2.rotation.triggers import CriticalTrigger
from mirage2.sinks import read_jsonl
from mirage2.state import LockBusy

ATTACKER_PID = 40001


class Clock:
    def __init__(self, t=1_000_000.0):
        self.t = t

    def __call__(self):
        return self.t


@pytest.fixture
def eng(make_engine):
    e = make_engine()
    assert e.init(role="edge_web").ok
    return e


def trig(eng, clock, cooldown=300):
    return CriticalTrigger(eng, cooldown_seconds=cooldown, now=clock, out=lambda s: None)


def honeytoken_event(eng, decoy=None):
    st = eng.store.load()["layers"]["data"]["active"]
    return schema.make_event(layer="data", event_type="honeytoken_access", host="node1",
                             decoy_id=decoy or st["decoy_id"],
                             details={"path": st["path"], "pid": ATTACKER_PID})


def network_event(eng):
    return schema.make_event(layer="network", event_type="shell_command", host="node1",
                             decoy_id=eng.store.load()["layers"]["network"]["active"]["decoy_id"],
                             source_ip="203.0.113.7", details={"command": "id"})


def critical_rotations(eng):
    return [r for r in read_jsonl(eng.rotation_log_path)
            if r["action"] == "rotate" and r["ok"] and r["reason"].startswith("critical")]


def ids(eng):
    st = eng.store.load()
    return {l: st["layers"][l]["active"]["decoy_id"] for l in schema.LAYERS}


def test_critical_alert_rotates_only_the_affected_layer(eng):
    assert trig(eng, Clock()).on_event(honeytoken_event(eng)) == "rotated"
    assert ids(eng) == {"network": "network-g0001", "system": "system-g0001",
                        "software": "software-g0001", "data": "data-g0002"}
    assert eng.store.load()["generation"] == 2


def test_evidence_saved_before_rotation(eng):
    old = eng.store.load()["layers"]["data"]["active"]
    ev = honeytoken_event(eng)
    eng.pipeline.process(ev)
    trig(eng, Clock()).on_event(ev)
    (folder,) = list((eng.cfg.home / "evidence").iterdir())
    assert "data-g0001" in folder.name
    profile = json.loads((folder / "profile.json").read_text())
    assert profile["decoy_id"] == "data-g0001" and profile["path"] == old["path"]
    assert profile["content"] == old["content"]             # what the attacker saw
    assert json.loads((folder / "trigger_event.json").read_text())["event_id"] == ev["event_id"]
    assert ev["event_id"] in {e["event_id"] for e in read_jsonl(folder / "related_events.jsonl")}
    manifest = json.loads((folder / "manifest.json").read_text())
    assert manifest["backend"] == "sim" and set(manifest["sha256"]) >= {"profile.json", "trigger_event.json"}
    # evidence is written before the rotation, so the old file still existed at capture time
    assert manifest["captured_before_rotation"] is True
    assert (folder / "profile.json").stat().st_mode & 0o077 == 0


def test_ten_critical_alerts_in_cooldown_cause_exactly_one_rotation(eng):
    clock = Clock()
    t = trig(eng, clock)
    results = []
    for i in range(10):
        clock.t += 10                      # all within 300 s
        results.append(t.on_event(honeytoken_event(eng)))
    assert results.count("rotated") == 1 and results.count("merged") == 9
    assert len(critical_rotations(eng)) == 1
    assert eng.store.load()["generation"] == 2
    merged = [r for r in read_jsonl(eng.rotation_log_path) if r["action"] == "critical_merged"]
    assert len(merged) == 9


def test_rotation_again_after_cooldown(eng):
    clock = Clock()
    t = trig(eng, clock)
    assert t.on_event(honeytoken_event(eng)) == "rotated"
    clock.t += 299
    assert t.on_event(honeytoken_event(eng)) == "merged"
    clock.t += 2                           # 301 s after the rotation
    assert t.on_event(honeytoken_event(eng)) == "rotated"
    assert len(critical_rotations(eng)) == 2


def test_cooldown_is_per_layer(eng):
    t = trig(eng, Clock())
    assert t.on_event(honeytoken_event(eng)) == "rotated"
    assert t.on_event(network_event(eng)) == "rotated"
    assert ids(eng)["network"] == "network-g0003" and ids(eng)["data"] == "data-g0002"


def test_cooldown_survives_restart(eng):
    clock = Clock()
    assert trig(eng, clock).on_event(honeytoken_event(eng)) == "rotated"
    clock.t += 60
    assert trig(eng, clock).on_event(honeytoken_event(eng)) == "merged"


@pytest.mark.parametrize("etype,layer", [("admin_scan", "software"), ("auth_failed", "system"),
                                         ("probe", "network"), ("brute_force", "data")])
def test_non_critical_alerts_never_rotate(eng, etype, layer):
    ev = schema.make_event(layer=layer, event_type=etype, host="node1",
                           decoy_id=eng.store.load()["layers"][layer]["active"]["decoy_id"])
    assert trig(eng, Clock()).on_event(ev) == "ignored"
    assert eng.store.load()["generation"] == 1


def test_selftest_marked_critical_event_never_rotates(eng):
    ev = honeytoken_event(eng)
    ev["details"]["self_test"] = True
    assert trig(eng, Clock()).on_event(ev) == "ignored"
    assert eng.store.load()["generation"] == 1
    assert not (eng.cfg.home / "evidence").exists()


def test_failed_rotation_keeps_old_decoy_and_does_not_start_cooldown(eng):
    clock = Clock()
    t = trig(eng, clock)
    eng.backend["data"].set_audit_enabled(2)
    assert t.on_event(honeytoken_event(eng)) == "failed"
    assert ids(eng)["data"] == "data-g0001"
    eng.backend["data"].set_audit_enabled(1)
    clock.t += 5
    assert t.on_event(honeytoken_event(eng)) == "rotated"


def test_busy_lock_keeps_trigger_pending_and_retries(eng, make_engine):
    clock = Clock()
    t = trig(eng, clock)
    with make_engine().store.lock(timeout=0):
        assert t.on_event(honeytoken_event(eng)) == "busy"
    assert eng.store.load()["generation"] == 1
    t.retry_pending()
    assert ids(eng)["data"] == "data-g0002"
    t.retry_pending()                       # pending was cleared: no second rotation
    assert eng.store.load()["generation"] == 2


# ---------------------------------------------------------------- end to end
def test_simulated_honeytoken_reads_through_collector_rotate_once(eng):
    clock = Clock()
    c = Collector(eng, trigger=trig(eng, clock), out=lambda s: None)
    d = eng.backend["data"]
    for _ in range(10):
        path = eng.store.load()["layers"]["data"]["active"]["path"]
        d.access(path, pid=ATTACKER_PID)
        c.poll_once()
    assert len(critical_rotations(eng)) == 1
    assert ids(eng)["data"] == "data-g0002"
    evs = [e for e in read_jsonl(eng.pipeline.events_path) if e["event_type"] == "honeytoken_access"]
    assert len(evs) == 10
    # the rotation's own self-test read of the new honeytoken did not trigger anything
    c.poll_once()
    assert len(critical_rotations(eng)) == 1


def test_selftests_from_many_rotations_never_trigger(eng):
    clock = Clock()
    c = Collector(eng, trigger=trig(eng, clock, cooldown=0), out=lambda s: None)
    for _ in range(3):
        assert eng.rotate(reason="manual").ok
        c.poll_once()
    assert critical_rotations(eng) == []
    assert eng.store.load()["generation"] == 4


def test_old_event_for_a_decoy_already_removed_is_stale_not_a_rotation(eng):
    clock = Clock()
    old_event = honeytoken_event(eng)                  # data-g0001
    assert eng.rotate(layers=["data"], reason="manual").ok   # grace 0: data-g0001 removed
    assert trig(eng, clock).on_event(old_event) == "stale"
    assert eng.store.load()["generation"] == 2


def test_event_for_decoy_still_in_grace_period_rotates(make_engine):
    e = make_engine(grace=300)
    e.init(role="edge_web")
    old_event = honeytoken_event(e)                    # data-g0001, still retiring
    assert e.rotate(layers=["data"], reason="manual").ok
    assert trig(e, Clock()).on_event(old_event) == "rotated"
