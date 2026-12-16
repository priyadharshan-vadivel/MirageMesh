"""M3: the collector follows the sandbox logs and events.jsonl and feeds the pipeline."""
import json
import os

import pytest

from mirage2 import schema
from mirage2.collector import Collector
from mirage2.pipeline import Pipeline
from mirage2.sinks import read_jsonl

ATTACKER_PID = 31337


def stored(e):
    return read_jsonl(e.pipeline.events_path)


@pytest.fixture
def eng(make_engine):
    e = make_engine()
    assert e.init(role="edge_web").ok
    return e


def test_selftests_from_init_and_rotation_are_never_stored_as_events(eng):
    assert eng.rotate(reason="manual").ok
    c = Collector(eng, trigger=None, out=lambda s: None)
    c.poll_once()
    assert stored(eng) == []
    # gen1 + gen2 self-tests: auth.log 2, audit 2, cowrie 1 (gen1's Cowrie folder and
    # log were removed when it retired with grace 0)
    assert c.stats["selftests_skipped"] == 5


def test_honeytoken_read_becomes_critical_event(eng):
    d = eng.backend["data"]
    path = eng.store.load()["layers"]["data"]["active"]["path"]
    d.access(path, pid=ATTACKER_PID, comm="cat", uid=1000)
    Collector(eng, trigger=None, out=lambda s: None).poll_once()
    (ev,) = stored(eng)
    assert (ev["layer"], ev["event_type"], ev["severity"]) == ("data", "honeytoken_access", "critical")
    assert ev["decoy_id"] == "data-g0001"
    assert ev["details"]["pid"] == ATTACKER_PID and ev["details"]["path"] == path


def test_root_activity_with_rotation_key_but_other_pid_still_alerts(eng):
    d = eng.backend["data"]
    path = eng.store.load()["layers"]["data"]["active"]["path"]
    d.access(path, pid=ATTACKER_PID, comm="cat", uid=0)          # root, same key as self-test
    Collector(eng, trigger=None, out=lambda s: None).poll_once()
    assert len(stored(eng)) == 1


def test_cowrie_attacker_record_is_stored(eng):
    net = eng.backend["network"]
    log = net.cowrie_log("network-g0001")
    with log.open("a") as fh:
        fh.write(json.dumps({"eventid": "cowrie.login.success", "src_ip": "203.0.113.9",
                             "username": "root", "password": "x1", "session": "abc",
                             "timestamp": "2026-12-15T10:00:00.000000Z"}) + "\n")
    Collector(eng, trigger=None, out=lambda s: None).poll_once()
    (ev,) = stored(eng)
    assert ev["event_type"] == "decoy_login" and ev["decoy_id"] == "network-g0001"
    assert ev["source_ip"] == "203.0.113.9"


def test_auth_log_line_for_pool_account_is_stored(eng):
    sysb = eng.backend["system"]
    with sysb.auth_log.open("a") as fh:
        fh.write("Dec 15 10:00:01 node1 sshd[811]: Accepted publickey for deploy-key "
                 "from 203.0.113.9 port 5 ssh2\n")
    Collector(eng, trigger=None, out=lambda s: None).poll_once()
    (ev,) = stored(eng)
    assert ev["event_type"] == "decoy_login" and ev["username"] == "deploy-key"


def test_forged_selftest_text_in_auth_log_is_still_an_attack(eng):
    sysb = eng.backend["system"]
    with sysb.auth_log.open("a") as fh:
        fh.write("Dec 15 10:00:01 node1 sshd[811]: Failed password for invalid user sys-check "
                 "from 203.0.113.9 port 5 ssh2 mirage-selftest=deadbeef\n")
    Collector(eng, trigger=None, out=lambda s: None).poll_once()
    (ev,) = stored(eng)
    assert "self_test" not in ev["details"]


def test_no_duplicates_across_polls_and_restarts(eng):
    d = eng.backend["data"]
    path = eng.store.load()["layers"]["data"]["active"]["path"]
    d.access(path, pid=ATTACKER_PID)
    Collector(eng, trigger=None, out=lambda s: None).poll_once()
    c = Collector(eng, trigger=None, out=lambda s: None)
    c.poll_once()
    c.poll_once()
    assert len(stored(eng)) == 1
    d.access(path, pid=ATTACKER_PID)
    Collector(eng, trigger=None, out=lambda s: None).poll_once()
    assert len(stored(eng)) == 2


def test_new_network_decoy_log_is_followed_after_rotation(eng):
    c = Collector(eng, trigger=None, out=lambda s: None)
    c.poll_once()
    assert eng.rotate(layers=["network"], reason="manual").ok
    with eng.backend["network"].cowrie_log("network-g0002").open("a") as fh:
        fh.write(json.dumps({"eventid": "cowrie.session.connect", "src_ip": "203.0.113.4",
                             "session": "s1", "timestamp": "2026-12-15T10:00:00Z"}) + "\n")
    c.poll_once()
    (ev,) = stored(eng)
    assert ev["decoy_id"] == "network-g0002"


def test_events_written_by_web_process_reach_trigger_without_being_restored(eng):
    seen = []

    class Recorder:
        def on_event(self, ev):
            seen.append(ev["event_id"])
            return "ignored"

        def retry_pending(self):
            pass

    other = Pipeline(eng.cfg.home / "logs")          # e.g. the `serve` process
    ev = schema.make_event(layer="software", event_type="admin_scan", host="node1",
                           decoy_id="software-g0001", source_ip="198.51.100.1")
    other.process(ev)
    c = Collector(eng, trigger=Recorder(), out=lambda s: None)
    c.poll_once()
    c.poll_once()
    assert seen == [ev["event_id"]]
    assert len(stored(eng)) == 1
