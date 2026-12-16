"""M2: timer trigger and run loop."""
import random

from mirage2.rotation.triggers import Timer, run_loop
from mirage2.state import LockBusy


class FakeClock:
    def __init__(self):
        self.t = 1000.0
    def now(self):
        return self.t
    def sleep(self, s):
        self.t += s


def test_timer_delay_has_small_random_jitter():
    t = Timer(100, jitter_fraction=0.05, rng=random.Random(1))
    delays = [t.next_delay() for _ in range(200)]
    assert all(100 <= d <= 105 for d in delays)
    assert len(set(delays)) > 1


def test_timer_rejects_bad_interval():
    import pytest
    with pytest.raises(ValueError):
        Timer(0)


def test_run_loop_rotates_on_each_period(make_engine):
    e = make_engine()
    e.init(role="edge_web")
    clock = FakeClock()
    lines = []
    n = run_loop(e, Timer(20, 0.0), count=3, now=clock.now, sleep=clock.sleep, out=lines.append)
    assert n == 3
    assert e.store.load()["generation"] == 4
    assert clock.t - 1000.0 >= 60
    assert e.store.load()["last_rotation"]["reason"] == "timer"
    assert sum("generation" in l for l in lines) >= 3
    assert all("backend=sim" in l for l in lines if "generation" in l)


def test_run_loop_survives_failed_and_busy_rotation(make_engine, monkeypatch):
    e = make_engine()
    e.init(role="edge_web")
    real = e.rotate
    calls = {"n": 0}

    def flaky(**kw):
        calls["n"] += 1
        if calls["n"] == 1:
            raise LockBusy("busy")
        if calls["n"] == 2:
            e.backend["data"].set_audit_enabled(2)
            r = real(**kw)
            e.backend["data"].set_audit_enabled(1)
            return r
        return real(**kw)

    monkeypatch.setattr(e, "rotate", flaky)
    clock = FakeClock()
    lines = []
    n = run_loop(e, Timer(20, 0.0), count=1, now=clock.now, sleep=clock.sleep, out=lines.append)
    assert n == 1 and calls["n"] == 3
    assert e.store.load()["generation"] == 2
    assert any("busy" in l for l in lines) and any("FAILED" in l for l in lines)
