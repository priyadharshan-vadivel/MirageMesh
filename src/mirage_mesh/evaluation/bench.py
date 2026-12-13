"""Throughput benchmarks (FR-A5), per the paper's definition: emit + handle stages only.

Paper (Sec. VII-B, Table VI): 2,610-2,693 events/s over runs of 2,000 / 2,000 / 10,000 events (0.38 ms mean).
``emit_handle`` runs measure ``Emitter.append`` (validate, serialise, fsync) plus ``AlertPipeline.handle``
(parse, validate, format, log, notify) on events/messages prepared outside the timed region.
Sequential, single process, unbatched.

EXTENSION (not in paper): ``full_chain`` runs the whole harness chain, including the adapter, the rule
evaluator and our two SIEM stand-ins (file read-back, AR-message construction).
"""

from __future__ import annotations

import time
from pathlib import Path
from typing import Any

from mirage_mesh.emitter import Emitter
from mirage_mesh.evaluation.drive import ChainDriver
from mirage_mesh.evaluation.harness import Harness
from mirage_mesh.evaluation.rule_eval import RuleSet
from mirage_mesh.evaluation.wazuh_standin import make_alert, make_ar_message
from mirage_mesh.pipeline.log import OrchestrationLog
from mirage_mesh.pipeline.notifiers.file import FileNotifier
from mirage_mesh.pipeline.pipeline import AlertPipeline
from mirage_mesh.schema.event import DecoyAlertEvent

PAPER_RUNS = (2000, 2000, 10000)
FULL_CHAIN_EVENTS = 2000


def _prepare(attack: list[dict[str, Any]]) -> list[tuple[DecoyAlertEvent, str]]:
    """(event, AR message) for every attack observation, built outside any timed region."""
    driver, rules = ChainDriver(None), RuleSet.load()
    out = []
    for o in attack:
        (ev,) = driver.inject(o["layer"], o["raw"])
        m = rules.pick_deepest(rules.matches(ev.to_envelope()))
        assert m is not None
        out.append((ev, make_ar_message(make_alert(ev.to_payload(), m, schema_version=ev.schema_version))))
    return out


def run_bench(attack: list[dict[str, Any]], work_dir: Path, runs: tuple[int, ...] = PAPER_RUNS) -> dict[str, Any]:
    work_dir = Path(work_dir)
    prepared = _prepare(attack)
    out: dict[str, Any] = {"emit_handle": []}
    for i, n in enumerate((25, *runs)):  # first (25) is an unreported warm-up
        emitter = Emitter(work_dir / f"emit{i}" / "logs")
        d = work_dir / f"emit{i}"
        pipe = AlertPipeline([FileNotifier(d / "n.log")], OrchestrationLog(d / "o.log"))
        t = time.perf_counter()
        for k in range(n):
            ev, msg = prepared[k % len(prepared)]
            emitter.append(ev)
            pipe.handle(msg)
        rate = n / (time.perf_counter() - t)
        if i:
            out["emit_handle"].append({"events": n, "events_per_s": rate, "mean_ms_per_event": 1000 / rate})
    h = Harness(work_dir / "full")
    h.warmup(attack)
    t = time.perf_counter()
    for k in range(FULL_CHAIN_EVENTS):
        h.run_attack(attack[k % len(attack)])
    out["full_chain"] = {"events": FULL_CHAIN_EVENTS, "events_per_s": FULL_CHAIN_EVENTS / (time.perf_counter() - t)}
    return out
