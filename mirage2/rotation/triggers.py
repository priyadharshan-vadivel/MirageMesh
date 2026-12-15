"""Rotation triggers. M2: the timer. (Critical-alert trigger and cooldown are M3.)"""
from __future__ import annotations

import random
import time

from ..state import LockBusy


class Timer:
    """Fixed period plus a small random delay, so rotations are not exactly predictable."""

    def __init__(self, interval: float, jitter_fraction: float = 0.05, rng=None):
        if interval <= 0:
            raise ValueError("interval must be > 0 seconds")
        if not 0 <= jitter_fraction <= 0.5:
            raise ValueError("jitter_fraction must be between 0 and 0.5")
        self.interval = float(interval)
        self.jitter = float(jitter_fraction)
        self.rng = rng or random.SystemRandom()

    def next_delay(self) -> float:
        return self.interval + self.rng.uniform(0, self.interval * self.jitter)


def run_loop(engine, timer: Timer, *, count=None, now=time.monotonic, sleep=time.sleep,
             out=print, stop=None, tick=1.0, busy_retry=5.0) -> int:
    """Rotate every timer period. Returns the number of successful rotations.

    count=None runs until `stop` is set (or Ctrl-C). Retirement of old decoys whose
    grace period has passed is checked on every tick.
    """
    backend = engine.cfg.backend
    done = 0
    deadline = now() + timer.next_delay()
    out(f"timer started: every {timer.interval:g}s (+ up to {timer.jitter:.0%} random delay), "
        f"next rotation in {deadline - now():.1f}s  backend={backend}")
    while count is None or done < count:
        if stop is not None and stop.is_set():
            break
        remaining = deadline - now()
        if remaining > 0:
            sleep(min(tick, remaining))
            try:
                engine.retire_due()
            except LockBusy:
                pass
            continue
        try:
            res = engine.rotate(reason="timer")
        except LockBusy:
            out(f"rotation busy (another rotation holds the lock); retrying in {busy_retry:g}s")
            deadline = now() + busy_retry
            continue
        ts = time.strftime("%H:%M:%S")
        if res.ok:
            done += 1
            out(f"[{ts}] timer rotation -> generation {res.generation} "
                f"({', '.join(res.layers)})  backend={backend}")
        else:
            out(f"[{ts}] timer rotation FAILED at {res.failed_step}: {res.error}; "
                f"old decoys kept (generation {res.generation})  backend={backend}")
        deadline = now() + timer.next_delay()
    return done
