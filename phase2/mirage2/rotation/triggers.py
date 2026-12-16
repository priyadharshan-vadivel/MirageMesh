"""Rotation triggers. M2: the timer. (Critical-alert trigger and cooldown are M3.)"""
from __future__ import annotations

import json
import random
import time

from ..state import LockBusy, atomic_write_text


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


class CriticalTrigger:
    """Rotate the affected layer after a Critical alert, with a per-layer cooldown.

    on_event() returns one of:
      ignored  - not critical, or a self-test
      merged   - inside the layer's cooldown: already handled by the last rotation
      stale    - the attacked decoy no longer exists (old event); nothing to rotate
      rotated  - evidence saved, then the layer rotated
      failed   - rotation failed; old decoy kept; cooldown NOT started
      busy     - another rotation holds the lock; kept pending and retried
    The cooldown is stored in run/triggers.json so a restart cannot reset it.
    """

    def __init__(self, engine, cooldown_seconds=300, now=time.time, out=print):
        self.e = engine
        self.cooldown = float(cooldown_seconds)
        self.now = now
        self.out = out
        self.path = engine.cfg.home / "run" / "triggers.json"
        self.pending = {}

    def _load(self) -> dict:
        try:
            return json.loads(self.path.read_text())
        except (FileNotFoundError, ValueError):
            return {}

    def _save(self, d):
        atomic_write_text(self.path, json.dumps(d, indent=2, sort_keys=True) + "\n")

    def _log(self, **rec):
        self.e._log(**rec)

    def on_event(self, ev) -> str:
        if ev.get("severity") != "critical" or ev.get("details", {}).get("self_test"):
            return "ignored"
        layer = ev["layer"]
        t = self.now()
        cool = self._load().get(layer)
        if cool and t - cool["rotated_at"] < self.cooldown:
            left = self.cooldown - (t - cool["rotated_at"])
            self._log(action="critical_merged", layer=layer, event_id=ev["event_id"],
                      event_type=ev["event_type"], merged_into_generation=cool["generation"],
                      cooldown_left_s=round(left, 1))
            self.out(f"MERGED critical {ev['event_type']} on {layer} into generation "
                     f"{cool['generation']} (cooldown {self.cooldown:g}s, {left:.0f}s left)")
            return "merged"
        return self._rotate(ev, t)

    def retry_pending(self):
        for layer, ev in list(self.pending.items()):
            del self.pending[layer]
            self.on_event(ev)

    def _rotate(self, ev, t) -> str:
        from ..evidence import save_evidence
        layer = ev["layer"]
        try:
            with self.e.store.lock(self.e.lock_timeout):
                st = self.e.store.load()
                ls = st["layers"].get(layer)
                if ls is None:
                    return "ignored"
                present = {ls["active"]["decoy_id"]} | {r["decoy_id"] for r in ls["retiring"]}
                if ev["decoy_id"] not in present:
                    self._log(action="critical_stale", layer=layer, event_id=ev["event_id"],
                              decoy_id=ev["decoy_id"])
                    self.out(f"STALE critical event for {ev['decoy_id']} (decoy already gone); no rotation")
                    return "stale"
                folder = save_evidence(self.e.cfg.home, self.e.cfg.backend, layer, ls, ev,
                                       self.e.pipeline.events_path)
        except LockBusy:
            self.pending[layer] = ev
            self.out(f"BUSY: rotation lock held; critical {ev['event_type']} on {layer} kept pending")
            return "busy"
        self.out(f"TRIGGER critical {ev['event_type']} on {ev['decoy_id']}: evidence saved to {folder}")
        reason = f"critical:{ev['event_type']} event={ev['event_id']}"
        try:
            res = self.e.rotate(layers=[layer], reason=reason)
        except LockBusy:
            self.pending[layer] = ev
            self.out(f"BUSY: rotation lock held; critical {ev['event_type']} on {layer} kept pending")
            return "busy"
        if not res.ok:
            self.out(f"FAILED rotation of {layer} at {res.failed_step}: {res.error}; old decoy kept")
            return "failed"
        d = self._load()
        d[layer] = {"rotated_at": t, "generation": res.generation, "event_id": ev["event_id"]}
        self._save(d)
        self.out(f"ROTATED {layer} -> generation {res.generation} (reason: critical "
                 f"{ev['event_type']})  backend={self.e.cfg.backend}")
        return "rotated"
