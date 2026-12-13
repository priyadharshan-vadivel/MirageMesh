"""Pinned harness assertions (counts only: no timing assertions, which depend on the host)."""

from pathlib import Path
from typing import Any

import pytest

from mirage_mesh.evaluation.corpus import ROOT, read_jsonl
from mirage_mesh.evaluation.harness import Harness, percentile_nearest_rank, run_benign, run_harness
from mirage_mesh.evaluation.rule_eval import Rule, RuleSet, load_rules

ATTACK = read_jsonl(ROOT / "corpora/attack/attack.jsonl")
BENIGN = read_jsonl(ROOT / "corpora/benign/benign.jsonl")


@pytest.fixture(scope="module")
def result(tmp_path_factory: pytest.TempPathFactory) -> dict[str, Any]:
    return run_harness(ATTACK, BENIGN, tmp_path_factory.mktemp("harness"))


def test_pinned_paper_counts(result: dict[str, Any]) -> None:
    r = result
    assert (r["attack_total"], r["events_produced"]) == (171, 171)
    assert r["rule_match_both"] == 171 and r["adapter_fidelity"] == 171 and r["log_fidelity"] == 171
    assert (r["critical_total"], r["critical_escalated"], r["escalation_exact"]) == (79, 79, 171)
    assert (r["roundtrip_ok"], r["notified"]) == (171, 171)
    assert r["failed_ids"] == []
    assert (r["layers_covered"], r["stages_covered"], len(r["techniques_covered"])) == (4, 7, 8)


def test_pinned_benign(result: dict[str, Any]) -> None:
    b = result["benign"]
    assert (b["total"], b["false_positives"], b["bytes_written"], b["rule_matches_on_written"]) == (1050, 0, 0, 0)
    assert b["by_category"]["lookalike"] == {"total": 150, "false_positives": 0}
    assert round(result["fp_upper_bound_rule_of_three"] * 100, 2) == 0.29


def test_pinned_metrics(result: dict[str, Any]) -> None:
    m = result["metrics"]
    assert (m["LC"], m["KC"]) == (1.0, 1.0)
    assert round(m["ID"], 3) == 0.732 and m["FPR"] == 0.0
    assert 0.0 <= m["NL"] <= 1.0 and 0.9 < m["DEM"] <= 1.0  # NL itself is host-dependent: not pinned


def test_stage_timings_recorded(result: dict[str, Any]) -> None:
    stages = result["latency_ms"]["stages"]
    assert list(stages)[:5] == ["adapter", "emit", "rules", "ar_parse", "pipeline"]  # paper Table VII
    assert set(stages) - set(list(stages)[:5]) == {"collect", "ar_message"}  # EXTENSION stand-ins
    lat = result["latency_ms"]
    assert lat["total"]["p95"] >= lat["total"]["median"] > 0
    assert lat["total_with_readback"]["mean"] > lat["total"]["mean"]  # extension stages excluded from comparable total
    assert result["metrics"]["DEM_with_readback"] <= result["metrics"]["DEM"]


def test_percentile_nearest_rank() -> None:
    assert percentile_nearest_rank([1, 2, 3, 4, 5, 6, 7, 8, 9, 10], 95) == 10
    assert percentile_nearest_rank(list(range(1, 101)), 95) == 95
    assert percentile_nearest_rank([7.0], 95) == 7.0


def _mutated(tmp_path: Path, old: str, new: str) -> RuleSet:
    from mirage_mesh.evaluation.rule_eval import DEFAULT_RULES

    p = tmp_path / "r.xml"
    p.write_text(DEFAULT_RULES.read_text(encoding="utf-8").replace(old, new), encoding="utf-8")
    return RuleSet([r for r in load_rules(p) if isinstance(r, Rule)])


def test_harness_can_fail_broken_layer_rule(tmp_path: Path) -> None:
    rules = _mutated(tmp_path, "^data$", "^datax$")
    h = Harness(tmp_path / "w", rules)
    res = [h.run_attack(o) for o in ATTACK]
    assert sum(r.layer_rule_ok for r in res) == 171 - 14  # the 14 data events lose their layer rule


def test_harness_can_fail_broken_escalation(tmp_path: Path) -> None:
    rules = _mutated(tmp_path, "^critical$", "^crit$")
    h = Harness(tmp_path / "w", rules)
    res = [h.run_attack(o) for o in ATTACK]
    assert sum(r.critical_ok for r in res) == 171 - 79


def test_benign_detects_false_positive(tmp_path: Path) -> None:
    bad = [{"id": "B-X", "category": "lookalike", "layer": "system", "input_type": "line",
            "raw": "2026-11-04T09:30:01.000000+00:00 h sshd[1]: Failed password for backup-admin from 192.0.2.1 port 1 ssh2"}]
    r = run_benign(bad, tmp_path)
    assert r["false_positives"] == 1 and r["bytes_written"] > 0 and r["rule_matches_on_written"] > 0
