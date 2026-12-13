"""Full-chain harness (FR-A2, paper Sec. VII-A): production code from adapter to notifier.

Replaced, as in the paper's harness: Cowrie / auditd / the Wazuh agent (native samples are injected
instead) and Wazuh's daemons. The stand-ins for the latter are deliberately faithful to the data flow:
after the emitter, every stage works from the line READ BACK from the decoy's log file (stand-in for
logcollector + JSON decoder), never from the in-memory event object. The alert/AR message is built from
those decoded fields, so E3 (round trip) compares the pipeline's rebuilt event with the adapter's
original instead of an object with itself.

Stage boundaries below are OUR definitions (the paper's five per-stage labels are not in the plan):
adapter (parse+KB+validate; for software also HTTP routing), emit (serialise+append+fsync),
collect (read back + decode), rules (Python rule evaluator), ar_message (alert + AR JSON stand-in),
pipeline (AlertPipeline.handle: validate, format, log, notify). The handler is called in-process:
no interpreter start-up per alert (paper's 0.88 ms excludes it too; risk R10).
"""

from __future__ import annotations

import json
import math
import statistics
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from mirage_mesh.emitter import Emitter
from mirage_mesh.evaluation import metrics
from mirage_mesh.evaluation.drive import ChainDriver
from mirage_mesh.evaluation.rule_eval import RuleSet, layer_rule_ids
from mirage_mesh.evaluation.wazuh_standin import make_alert, make_ar_message
from mirage_mesh.pipeline.log import OrchestrationLog
from mirage_mesh.pipeline.notifiers.file import FileNotifier
from mirage_mesh.pipeline.pipeline import AlertPipeline
from mirage_mesh.schema.event import DecoyAlertEvent

STAGES = ("adapter", "emit", "collect", "rules", "ar_message", "pipeline")
CRITICAL_RULE = 100210
BASE_RULE = 100200


@dataclass
class ObsResult:
    id: str
    layer: str
    event: DecoyAlertEvent | None = None
    adapter_ok: bool = False
    log_fidelity: bool = False
    base_rule_ok: bool = False
    layer_rule_ok: bool = False
    critical_ok: bool = False          # critical -> 100210 fires; non-critical -> it does not
    roundtrip_ok: bool = False
    notified: bool = False
    stage_ns: dict[str, int] = field(default_factory=dict)
    total_ns: int = 0


def percentile_nearest_rank(values: list[float], pct: float) -> float:
    """Nearest-rank percentile: the value at index ceil(pct/100 * n) - 1 of the sorted sample."""
    s = sorted(values)
    return s[max(0, math.ceil(pct / 100 * len(s)) - 1)]


class Harness:
    def __init__(self, work_dir: Path, rules: RuleSet | None = None) -> None:
        self.work = Path(work_dir)
        self.emitter = Emitter(self.work / "logs")
        self.driver = ChainDriver(None)  # collects events; persisting is a separate, timed stage
        self.rules = rules or RuleSet.load()
        self.layer_rule = layer_rule_ids(self.rules.rules)
        self.pipeline = AlertPipeline(
            [FileNotifier(self.work / "notifications.log")], OrchestrationLog(self.work / "orchestration.log")
        )
        self._offsets: dict[Path, int] = {}

    def _collect(self, path: Path) -> dict[str, Any] | None:
        """Read what was appended since last time and decode it (logcollector + decoder stand-in)."""
        with open(path, "rb") as fh:
            fh.seek(self._offsets.get(path, 0))
            data = fh.read()
        self._offsets[path] = self._offsets.get(path, 0) + len(data)
        lines = data.splitlines()
        if len(lines) != 1:
            return None
        doc = json.loads(lines[0])
        return doc if isinstance(doc, dict) else None

    def run_attack(self, obs: dict[str, Any]) -> ObsResult:
        pc = time.perf_counter_ns
        r = ObsResult(obs["id"], obs["layer"])
        t0 = pc()
        events = self.driver.inject(obs["layer"], obs["raw"])
        t1 = pc()
        if len(events) != 1:
            return r
        ev = r.event = events[0]
        x = obs["expected"]
        got = (ev.decoy_type, ev.event_action, ev.severity, ev.kill_chain_stage, list(ev.mitre_techniques))
        r.adapter_ok = got == (x["decoy_type"], x["action"], x["severity"], x["stage"], x["techniques"])
        self.emitter.append(ev)
        path = self.emitter.path_for(ev)
        t2 = pc()
        decoded = self._collect(path)
        t3 = pc()
        if decoded is None:
            return r
        matches = self.rules.matches(decoded)
        deepest = self.rules.pick_deepest(matches)
        t4 = pc()
        r.log_fidelity = decoded.get("mirage_mesh") == ev.to_fields()
        ids = {m.rule_id for m in matches}
        r.base_rule_ok = BASE_RULE in ids
        r.layer_rule_ok = self.layer_rule.get(obs["layer"], -1) in ids
        r.critical_ok = (CRITICAL_RULE in ids) == (x["severity"] == "critical")
        if deepest is None:
            return r
        message = make_ar_message(make_alert(decoded["mirage_mesh"], deepest, str(path)))
        t5 = pc()
        res = self.pipeline.handle(message)
        t6 = pc()
        r.roundtrip_ok = res.event == ev
        r.notified = res.notified
        marks = [t0, t1, t2, t3, t4, t5, t6]
        r.stage_ns = {s: marks[i + 1] - marks[i] for i, s in enumerate(STAGES)}
        r.total_ns = t6 - t0
        return r

    def warmup(self, attack: list[dict[str, Any]], n: int = 25) -> None:
        for o in attack[:n]:
            self.run_attack(o)


def run_benign(benign: list[dict[str, Any]], work_dir: Path, rules: RuleSet | None = None) -> dict[str, Any]:
    """Production mode: the real emitter is wired in. A benign observation must return no event, append
    no bytes to any decoy log, and (were anything written) match no rule."""
    rules = rules or RuleSet.load()
    logs = work_dir / "benign_logs"
    driver = ChainDriver(Emitter(logs))
    false_positives: list[str] = []
    by_category: dict[str, list[int]] = {}
    for o in benign:
        fp = bool(driver.inject(o["layer"], o["raw"]))
        if fp:
            false_positives.append(o["id"])
        c = by_category.setdefault(o["category"], [0, 0])
        c[0] += 1
        c[1] += fp
    written = sum(f.stat().st_size for f in logs.glob("*")) if logs.exists() else 0
    rule_hits = 0
    for f in logs.glob("*.jsonl") if logs.exists() else []:
        rule_hits += sum(bool(rules.matches(line)) for line in f.read_text(encoding="utf-8").splitlines())
    return {"total": len(benign), "false_positives": len(false_positives), "fp_ids": false_positives,
            "bytes_written": written, "rule_matches_on_written": rule_hits,
            "by_category": {k: {"total": v[0], "false_positives": v[1]} for k, v in by_category.items()}}


def _stats_ms(ns: list[int]) -> dict[str, float]:
    ms = [v / 1e6 for v in ns]
    return {"mean": statistics.fmean(ms), "median": statistics.median(ms), "p95": percentile_nearest_rank(ms, 95),
            "max": max(ms)}


def _count(results: list[ObsResult], attr: str) -> int:
    return sum(bool(getattr(r, attr)) for r in results)


def _fully_ok(r: ObsResult) -> bool:
    return all((r.adapter_ok, r.roundtrip_ok, r.notified, r.base_rule_ok, r.layer_rule_ok, r.critical_ok))


def run_harness(
    attack: list[dict[str, Any]],
    benign: list[dict[str, Any]],
    work_dir: Path,
    weights: tuple[float, ...] = metrics.DEFAULT_WEIGHTS,
    tau_s: float = 1.0,
    warmup: bool = True,
) -> dict[str, Any]:
    work_dir = Path(work_dir)
    if warmup:  # exclude first-call costs (imports, first Flask request, regex compilation)
        Harness(work_dir / "warmup").warmup(attack)
    h = Harness(work_dir / "attack")
    results = [h.run_attack(o) for o in attack]
    done = [r for r in results if r.event is not None]
    events = [r.event for r in done if r.event is not None]
    critical = [r for r in done if r.event is not None and r.event.severity == "critical"]
    benign_res = run_benign(benign, work_dir)
    lc, kc = metrics.layer_coverage(events), metrics.kill_chain_coverage(events)
    id_ = metrics.interaction_depth(events)
    nl = metrics.normalized_latency([r.total_ns / 1e9 for r in done], tau_s)
    fpr = metrics.false_positive_rate(benign_res["false_positives"], benign_res["total"])
    bound = metrics.rule_of_three_upper_bound(benign_res["total"]) if benign_res["false_positives"] == 0 else None
    return {
        "attack_total": len(results),
        "events_produced": len(events),
        "adapter_fidelity": _count(results, "adapter_ok"),
        "log_fidelity": _count(results, "log_fidelity"),
        "rule_base_match": _count(results, "base_rule_ok"),
        "rule_layer_match": _count(results, "layer_rule_ok"),
        "rule_match_both": sum(r.base_rule_ok and r.layer_rule_ok for r in results),
        "critical_total": len(critical),
        "critical_escalated": sum(r.critical_ok for r in critical),
        "escalation_exact": _count(results, "critical_ok"),
        "roundtrip_ok": _count(results, "roundtrip_ok"),
        "notified": _count(results, "notified"),
        "failed_ids": [r.id for r in results if not _fully_ok(r)],
        "layers_covered": len({e.decoy_layer for e in events}),
        "stages_covered": len({e.kill_chain_stage for e in events}),
        "techniques_covered": sorted({t for e in events for t in e.mitre_techniques}),
        "benign": benign_res,
        "fp_upper_bound_rule_of_three": bound,
        "metrics": {"LC": lc, "KC": kc, "ID": id_, "NL": nl, "FPR": fpr,
                    "DEM": metrics.dem(lc, kc, nl, id_, fpr, weights)},
        "latency_ms": {
            "total": _stats_ms([r.total_ns for r in done]),
            "stages": {s: _stats_ms([r.stage_ns[s] for r in done]) for s in STAGES},
        },
        "latency_ns_total": [r.total_ns for r in done],
    }
