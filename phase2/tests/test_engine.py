"""M1: make-before-break rotation engine on the sim backend."""
import json
import subprocess
import sys
import textwrap
import threading
from pathlib import Path

import pytest

from mirage2 import schema
from mirage2.sinks import read_jsonl
from mirage2.state import LockBusy

LAYERS = schema.LAYERS


def ids(engine):
    st = engine.store.load()
    return {l: st["layers"][l]["active"]["decoy_id"] for l in LAYERS}


def backend_ids(engine):
    return {l: engine.backend[l].current() for l in LAYERS}


def assert_consistent(engine):
    """State, backend and monitoring agree, and nothing is left over."""
    st = engine.store.load()
    assert st["pending"] is None
    for l in LAYERS:
        b = engine.backend[l]
        active = st["layers"][l]["active"]["decoy_id"]
        assert b.current() == active
        assert active in b.monitored()
        expected = {active} | {r["decoy_id"] for r in st["layers"][l]["retiring"]}
        assert b.present() == expected


# ---------------------------------------------------------------- happy path
def test_init_deploys_generation_1_on_all_four_layers(make_engine):
    e = make_engine()
    res = e.init(role="edge_web")
    assert res.ok, res.error
    st = e.store.load()
    assert st["generation"] == 1 and st["backend"] == "sim" and st["role"] == "edge_web"
    assert ids(e) == {l: f"{l}-g0001" for l in LAYERS}
    assert_consistent(e)


def test_init_twice_is_refused(make_engine):
    e = make_engine()
    assert e.init(role="edge_web").ok
    with pytest.raises(RuntimeError):
        e.init(role="edge_web")


def test_rotate_all_layers_makes_generation_2(make_engine):
    e = make_engine()
    e.init(role="edge_web")
    before = e.store.load()
    res = e.rotate(reason="manual")
    assert res.ok, res.error
    assert e.store.load()["generation"] == 2
    assert ids(e) == {l: f"{l}-g0002" for l in LAYERS}
    assert_consistent(e)
    after = e.store.load()
    b, a = before["layers"], after["layers"]
    assert a["network"]["active"]["port"] != b["network"]["active"]["port"]
    assert a["software"]["active"]["route"] != b["software"]["active"]["route"]
    assert a["data"]["active"]["path"] != b["data"]["active"]["path"]


def test_rotate_one_layer_only(make_engine):
    e = make_engine()
    e.init(role="edge_web")
    assert e.rotate(layers=["data"], reason="manual").ok
    assert ids(e) == {"network": "network-g0001", "system": "system-g0001",
                      "software": "software-g0001", "data": "data-g0002"}
    assert_consistent(e)


def test_data_layer_old_file_and_watch_removed_new_present(make_engine):
    e = make_engine()
    e.init(role="edge_web")
    d = e.backend["data"]
    old = e.store.load()["layers"]["data"]["active"]
    assert d.file_for(old["path"]).exists()
    assert d.watch_keys() == {old["audit_key"]}
    e.rotate(layers=["data"], reason="manual")
    new = e.store.load()["layers"]["data"]["active"]
    assert not d.file_for(old["path"]).exists()
    assert d.file_for(new["path"]).read_text() == new["content"]
    assert d.watch_keys() == {new["audit_key"]}
    persisted = d.persisted_rules_text()
    assert new["audit_key"] in persisted and old["audit_key"] not in persisted


def test_software_old_route_retired_not_forgotten(make_engine):
    e = make_engine()
    e.init(role="edge_web")
    old_route = e.store.load()["layers"]["software"]["active"]["route"]
    e.rotate(layers=["software"], reason="manual")
    routes = e.backend["software"].routes()
    new_route = e.store.load()["layers"]["software"]["active"]["route"]
    assert list(routes["active"]) == [new_route]
    assert old_route in routes["retired"]
    assert routes["retired"][old_route]["decoy_id"] == "software-g0001"


def test_system_accounts_swap(make_engine):
    e = make_engine()
    e.init(role="edge_web")
    old = {a["name"] for a in e.store.load()["layers"]["system"]["active"]["accounts"]}
    e.rotate(layers=["system"], reason="manual")
    new = {a["name"] for a in e.store.load()["layers"]["system"]["active"]["accounts"]}
    users = e.backend["system"].accounts()
    assert set(users) == new
    for u in users.values():
        assert u["shell"] == "/usr/sbin/nologin" and u["locked"]


def test_network_redirect_points_to_new_container(make_engine):
    e = make_engine()
    e.init(role="edge_web")
    e.rotate(layers=["network"], reason="manual")
    new = e.store.load()["layers"]["network"]["active"]
    redirect = e.backend["network"].redirect()
    assert redirect == {"target": new["decoy_id"], "port": new["port"]}


def test_grace_period_keeps_old_decoy_monitored_until_due(make_engine):
    e = make_engine(grace=300)
    e.init(role="edge_web")
    t0 = e.clock()
    e.rotate(layers=["data"], reason="manual")
    d = e.backend["data"]
    assert d.present() == {"data-g0001", "data-g0002"}
    assert "data-g0001" in d.monitored()
    assert e.retire_due(now=t0 + 10) == []
    assert e.retire_due(now=t0 + 301) == ["data-g0001"]
    assert d.present() == {"data-g0002"}
    assert_consistent(e)


def test_rotation_log_written_and_contains_no_generated_secrets(make_engine):
    e = make_engine()
    e.init(role="edge_web")
    e.rotate(reason="manual")
    log = e.rotation_log_path
    rows = read_jsonl(log)
    assert [r["action"] for r in rows if r["action"] in ("init", "rotate")] == ["init", "rotate"]
    assert all(r["backend"] == "sim" for r in rows)
    text = log.read_text()
    st = e.store.load()
    for c in st["layers"]["network"]["active"]["credentials"]:
        assert c["password"] not in text
    assert st["layers"]["data"]["active"]["content"].splitlines()[-1] not in text
    # rotation actions are not attacker events
    assert read_jsonl(e.pipeline.events_path) == []


def test_selftests_go_to_selftest_log(make_engine):
    e = make_engine()
    e.init(role="edge_web")
    st = read_jsonl(e.pipeline.selftest_path)
    assert {x["layer"] for x in st} == set(LAYERS)
    assert all(x["details"].get("self_test") for x in st)


# ---------------------------------------------------------------- no monitoring gap
def test_live_decoy_is_monitored_at_every_backend_call(make_engine):
    e = make_engine(grace=60)
    e.init(role="edge_web")
    seen = []

    def check(tag):
        for l in LAYERS:
            cur = e.backend[l].current()
            assert cur is not None and cur in e.backend[l].monitored(), (tag, l, cur)
        seen.append(tag)

    for l in LAYERS:
        b = e.backend[l]
        for name in ("prepare", "verify", "switch", "retire", "rollback"):
            orig = getattr(b, name)
            def wrapped(*a, _o=orig, _n=name, _l=l, **k):
                check(f"before {_l}.{_n}")
                r = _o(*a, **k)
                check(f"after {_l}.{_n}")
                return r
            setattr(b, name, wrapped)
    assert e.rotate(reason="manual").ok
    assert len(seen) >= 24


# ---------------------------------------------------------------- failure injection
STEPS = ["generate", "validate", "prepare", "verify_false", "verify_raises", "switch"]


@pytest.mark.parametrize("layer", LAYERS)
@pytest.mark.parametrize("step", STEPS)
def test_failure_at_each_step_keeps_old_decoys(make_engine, monkeypatch, layer, step):
    e = make_engine()
    assert e.init(role="edge_web").ok
    before_state = e.store.load()
    before = ids(e)
    b = e.backend[layer]
    boom = RuntimeError(f"injected {step}")

    if step == "generate":
        import mirage2.profiles as prof
        real = prof.generate
        monkeypatch.setattr(prof, "generate",
                            lambda l, *a, **k: (_ for _ in ()).throw(boom) if l == layer else real(l, *a, **k))
    elif step == "validate":
        from mirage2.rotation import layer_logic
        logic = layer_logic(layer)
        monkeypatch.setattr(logic, "sample_event", lambda p, host: {"layer": layer, "severity": "low"})
    elif step == "prepare":
        real = b.prepare
        def bad_prepare(p):
            real(p)                     # half-done prepare, then crash
            raise boom
        monkeypatch.setattr(b, "prepare", bad_prepare)
    elif step == "verify_false":
        monkeypatch.setattr(b, "verify", lambda p: (False, {"reason": "injected"}))
    elif step == "verify_raises":
        monkeypatch.setattr(b, "verify", lambda p: (_ for _ in ()).throw(boom))
    elif step == "switch":
        real = b.switch
        def bad_switch(new, old):
            real(new, old)              # switched, then failed: must be switched back
            raise boom
        monkeypatch.setattr(b, "switch", bad_switch)

    res = e.rotate(reason="manual")
    assert not res.ok
    assert res.failed_step == step.split("_")[0]
    monkeypatch.undo()
    assert e.store.load()["generation"] == before_state["generation"] == 1
    assert ids(e) == backend_ids(e) == before
    assert_consistent(e)
    fail = [r for r in read_jsonl(e.rotation_log_path) if r["action"] == "rotate"][-1]
    assert fail["ok"] is False and fail["failed_step"] == res.failed_step and fail["error"]
    # the system is still usable afterwards
    assert e.rotate(reason="after-failure").ok
    assert e.store.load()["generation"] == 2


def test_switch_failure_on_last_layer_switches_earlier_layers_back(make_engine, monkeypatch):
    e = make_engine()
    e.init(role="edge_web")
    before = ids(e)
    monkeypatch.setattr(e.backend["data"], "switch",
                        lambda new, old: (_ for _ in ()).throw(RuntimeError("late failure")))
    res = e.rotate(reason="manual")
    assert not res.ok and res.failed_step == "switch"
    monkeypatch.undo()
    assert backend_ids(e) == before
    assert_consistent(e)


def test_audit_rules_locked_refuses_rotation(make_engine):
    e = make_engine()
    e.init(role="edge_web")
    e.backend["data"].set_audit_enabled(2)
    res = e.rotate(reason="manual")
    assert not res.ok and "locked" in res.error
    assert ids(e)["data"] == "data-g0001"
    assert_consistent(e)


# ---------------------------------------------------------------- concurrency
def test_second_rotation_while_locked_is_refused(make_engine):
    e1 = make_engine()
    e1.init(role="edge_web")
    e2 = make_engine()
    with e1.store.lock(timeout=0):
        with pytest.raises(LockBusy):
            e2.rotate(reason="concurrent")
    assert e1.store.load()["generation"] == 1


def test_two_rotations_at_once_are_serialised(make_engine):
    e = make_engine()
    e.init(role="edge_web")
    results = []
    def worker():
        eng = make_engine()
        eng.lock_timeout = 30
        results.append(eng.rotate(reason="race"))
    ts = [threading.Thread(target=worker) for _ in range(2)]
    [t.start() for t in ts]
    [t.join() for t in ts]
    assert all(r.ok for r in results)
    assert e.store.load()["generation"] == 3
    assert_consistent(e)


# ---------------------------------------------------------------- crash recovery
CRASH_SCRIPT = textwrap.dedent("""
    import os, random, signal, sys
    from mirage2.config import load_config
    from mirage2.rotation.engine import build_engine
    home, layer, method = sys.argv[1], sys.argv[2], sys.argv[3]
    cfg = load_config(None, overrides={"home": home, "host": "node1",
          "rotation": {"retire_grace_seconds": 0}, "web": {"verify_url": None}})
    e = build_engine(cfg, rng=random.Random(5))
    b = e.backend[layer]
    real = getattr(b, method)
    def die(*a, **k):
        real(*a, **k)
        os.kill(os.getpid(), signal.SIGKILL)
    setattr(b, method, die)
    e.rotate(reason="crash-test")
""")


@pytest.mark.parametrize("layer", LAYERS)
@pytest.mark.parametrize("method", ["prepare", "verify", "switch", "retire"])
def test_killed_mid_rotation_recovers_on_restart(make_engine, tmp_path, layer, method):
    home = tmp_path / "home"
    e = make_engine(home=home)
    e.init(role="edge_web")
    script = tmp_path / "crash.py"
    script.write_text(CRASH_SCRIPT)
    proc = subprocess.run([sys.executable, str(script), str(home), layer, method],
                          cwd=str(Path(__file__).resolve().parents[1]))
    assert proc.returncode == -9                      # really killed
    json.loads((home / "state.json").read_text())     # state file is never torn

    e2 = make_engine(home=home)
    actions = e2.recover()
    assert actions                                    # something had to be cleaned up
    assert_consistent(e2)
    gen = e2.store.load()["generation"]
    # killed after every switch had been done -> roll forward; otherwise roll back
    assert gen in (1, 2)
    if method == "retire":
        assert gen == 2
    if method in ("prepare", "verify"):
        assert gen == 1
    assert e2.rotate(reason="after-crash").ok
    assert_consistent(e2)
