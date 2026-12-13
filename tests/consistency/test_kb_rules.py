from pathlib import Path

import pytest

from mirage_mesh.evaluation.rule_eval import (
    DEFAULT_RULES,
    RuleSet,
    consistency_problems,
    load_rules,
    os_regex,
)
from mirage_mesh.kb.loader import default_kb, load_kb
from mirage_mesh.schema.event import DecoyAlertEvent
from mirage_mesh.schema.vocab import TYPE_TO_LAYER

TEXT = DEFAULT_RULES.read_text(encoding="utf-8")


def event_for(dtype: str, action: str) -> DecoyAlertEvent:
    e = default_kb().lookup(dtype, action)
    assert e is not None
    return DecoyAlertEvent(
        decoy_id="d1", decoy_layer=TYPE_TO_LAYER[dtype], decoy_type=dtype, event_action=action,
        severity=e.severity, kill_chain_stage=e.stage, mitre_techniques=e.techniques,
    )


ALL = [(t, a) for t, a, _ in default_kb().items()]
LAYER_RULE = {"network": 100201, "system": 100202, "software": 100203, "data": 100204}


def test_real_files_are_consistent() -> None:
    assert consistency_problems(load_rules()) == []


@pytest.mark.parametrize("dtype_action", ALL, ids=[a for _, a in ALL])
def test_every_action_matches_base_layer_and_critical_rules(dtype_action: tuple[str, str]) -> None:
    dtype, action = dtype_action
    ev = event_for(dtype, action)
    ids = {m.rule_id for m in RuleSet.load().matches(ev.to_envelope())}
    expected = {100200, LAYER_RULE[ev.decoy_layer]} | ({100210} if ev.severity == "critical" else set())
    assert ids == expected


def test_matching_works_on_serialised_line() -> None:
    import json

    line = json.dumps(event_for("fake_ssh", "ssh_command").to_envelope())
    assert {m.rule_id for m in RuleSet.load().matches(line)} == {100200, 100201, 100210}


@pytest.mark.parametrize("bad", ["not json", "[]", "{}", '{"other":{"decoy_layer":"network"}}',
                                 '{"mirage_mesh":{"decoy_layer":""}}', b"\xff"])
def test_non_mirage_input_matches_nothing(bad: object) -> None:
    assert RuleSet.load().matches(bad) == []


def test_unknown_layer_only_matches_base() -> None:
    assert [m.rule_id for m in RuleSet.load().matches({"mirage_mesh": {"decoy_layer": "cloud", "severity": "critical"}})] == [100200]


def test_deepest_is_what_live_wazuh_alerts_on() -> None:
    rs = RuleSet.load()
    crit = rs.deepest(event_for("fake_ssh", "ssh_command").to_envelope())
    assert crit is not None and crit.rule_id == 100210
    assert crit.mitre == ()  # R7: the critical alert itself carries no per-layer ATT&CK ids
    high = rs.deepest(event_for("fake_ssh", "ssh_login_failed").to_envelope())
    assert high is not None and high.rule_id == 100201 and "T1110" in high.mitre


def test_groups_and_description() -> None:
    ms = {m.rule_id: m for m in RuleSet.load().matches(event_for("honeytoken_file", "file_read").to_envelope())}
    assert "mirage_mesh" in ms[100200].groups and "mirage_mesh_data" in ms[100204].groups
    assert ms[100210].description == "Mirage Mesh CRITICAL: data file_read"


def test_os_regex_dialect() -> None:
    assert os_regex(r"\.+").search("x") and not os_regex(r"\.+").search("")
    assert os_regex("^network$").search("network") and not os_regex("^network$").search("networks")


def _mutated(tmp_path: Path, old: str, new: str) -> list[str]:
    assert old in TEXT
    p = tmp_path / "rules.xml"
    p.write_text(TEXT.replace(old, new, 1), encoding="utf-8")
    return consistency_problems(load_rules(p))


def test_removed_technique_fails(tmp_path: Path) -> None:
    probs = _mutated(tmp_path, "<id>T1105</id>\n", "")
    assert probs == ["network: adapters can produce T1105 but the rule does not list it"]


def test_extra_technique_fails(tmp_path: Path) -> None:
    probs = _mutated(tmp_path, "<id>T1552</id>", "<id>T1552</id><id>T1003</id>")
    assert probs == ["data: rule lists T1003 but no adapter produces it"]


def test_missing_layer_rule_fails(tmp_path: Path) -> None:
    assert _mutated(tmp_path, "^software$", "^softwarex$") == ["software: no layer rule found"]


def test_kb_side_drift_fails() -> None:
    kb_text = Path(__file__).parents[2].joinpath("src/mirage_mesh/kb/knowledge_base.toml").read_text(encoding="utf-8")
    tmp = Path(__file__).parent / "_kb_tmp.toml"
    try:
        tmp.write_text(kb_text.replace('techniques = ["T1552"]', 'techniques = ["T1555"]'), encoding="utf-8")
        probs = consistency_problems(load_rules(), load_kb(tmp))
    finally:
        tmp.unlink(missing_ok=True)
    assert len(probs) == 2 and any("T1555" in p for p in probs) and any("T1552" in p for p in probs)
