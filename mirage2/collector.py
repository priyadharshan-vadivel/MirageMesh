"""Collector: follow the decoy logs, turn records into DecoyAlertEvents, feed the trigger.

Two stages each poll:
  1. sources -> pipeline: Cowrie JSON logs (one per network decoy), auth.log and
     the audit log are parsed; valid events are stored in events.jsonl, bad
     records are quarantined. Self-tests made by the rotation service are
     skipped only when BOTH the PID and a registered marker match.
  2. events.jsonl -> trigger: every stored event (including those written by
     the separate web process) is handed to the Critical trigger exactly once.
"""
from __future__ import annotations

import json
import time

from . import profiles
from .monitors import LineFollower
from .rotation import data as data_logic
from .rotation import network as net_logic
from .rotation import system as sys_logic


class Collector:
    def __init__(self, engine, trigger=None, out=print):
        self.e = engine
        self.trigger = trigger
        self.out = out
        self.offsets = engine.cfg.home / "run" / "followers"
        self._followers = {}
        self._events = LineFollower(engine.pipeline.events_path, self.offsets / "events.offset")
        self.stats = {"ingested": 0, "selftests_skipped": 0, "quarantined": 0, "seen": 0}

    def _follow(self, name, path) -> list[str]:
        f = self._followers.get(name)
        if f is None or f.path != path:
            f = self._followers[name] = LineFollower(path, self.offsets / f"{name}.offset")
        return f.read_new()

    def _ingest(self, raw):
        res = self.e.pipeline.process(raw)
        self.stats["ingested" if res.accepted else "quarantined"] += 1

    # ---------------------------------------------------------------- sources
    def _network(self):
        net = self.e.backend["network"]
        for name, path in net.log_sources().items():
            decoy_id = name.removeprefix("cowrie-")
            for line in self._follow(name, path):
                try:
                    rec = json.loads(line)
                except ValueError:
                    self._ingest(line)            # quarantined, never dropped
                    continue
                if net.is_selftest_record(rec):
                    self.stats["selftests_skipped"] += 1
                    continue
                ev = net_logic.parse_cowrie_record(rec, decoy_id, self.e.host)
                if ev:
                    self._ingest(ev)

    def _system(self):
        sysb = self.e.backend["system"]
        owners = sysb.owners()
        default = sysb.current()
        for name, path in sysb.log_sources().items():
            for line in self._follow(name, path):
                if sysb.is_selftest_line(line):
                    self.stats["selftests_skipped"] += 1
                    continue
                ev = sys_logic.parse_auth_line(line, profiles.ACCOUNT_POOL, owners, default, self.e.host)
                if ev:
                    self._ingest(ev)

    def _data(self):
        d = self.e.backend["data"]
        for name, path in d.log_sources().items():
            lines = self._follow(name, path)
            if not lines:
                continue
            marks = {(int(m["pid"]), m["key"]) for m in d.selftests()}   # read after the lines
            for ev in data_logic.audit_lines_to_events(lines, self.e.host, selftests=[]):
                if (ev["details"]["pid"], ev["details"]["audit_key"]) in marks:
                    self.stats["selftests_skipped"] += 1
                    continue
                self._ingest(ev)

    # ---------------------------------------------------------------- loop
    def poll_once(self) -> dict:
        self._network()
        self._system()
        self._data()
        if self.trigger is not None:
            self.trigger.retry_pending()
        for line in self._events.read_new():
            ev = json.loads(line)
            self.stats["seen"] += 1
            self.out(f"ALERT {ev['severity']:8s} {ev['layer']:8s} {ev['event_type']:17s} "
                     f"{ev['technique_id']} decoy={ev['decoy_id']} src={ev['source_ip']}")
            if self.trigger is not None:
                self.trigger.on_event(ev)
        return dict(self.stats)


def run_collector(collector, *, poll=0.5, once=False, duration=None, stop=None,
                  sleep=time.sleep, now=time.monotonic):
    end = None if duration is None else now() + duration
    while True:
        collector.poll_once()
        if once or (stop is not None and stop.is_set()) or (end is not None and now() >= end):
            return collector.stats
        sleep(poll)
