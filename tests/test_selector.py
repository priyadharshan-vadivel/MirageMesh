"""M4: ATT&CK-based decoy selection (section 8). Expected values are hand-derived."""
import json
from pathlib import Path

import pytest

from mirage2.selector import RolesError, load_roles, main, select

ROOT = Path(__file__).resolve().parents[1]
ROLES = ROOT / "config" / "roles.yaml"


@pytest.fixture(scope="module")
def roles():
    return load_roles(ROLES)


def picks(result):
    return [(p.layer, round(p.score, 6)) for p in result]


# --- the table in section 8 ---------------------------------------------------
def test_edge_web_budget_2_matches_section_8(roles):
    assert picks(select("edge_web", 2, roles)) == [("network", 0.65), ("software", 0.30)]


def test_internal_data_budget_2_matches_section_8(roles):
    assert picks(select("internal_data", 2, roles)) == [("system", 0.55), ("data", 0.30)]


def test_ssh_bastion_budget_2_gives_network_and_system(roles):
    # hand-derived: network .15+.10+.25+.05+.30=.85; then system T1548 only = .10
    assert picks(select("ssh_bastion", 2, roles)) == [("network", 0.85), ("system", 0.10)]


def test_greedy_only_counts_uncovered_techniques(roles):
    # edge_web, full budget: after network+software only T1552 (.03) and T1548 (.02) remain
    assert picks(select("edge_web", 4, roles)) == [
        ("network", 0.65), ("software", 0.30), ("data", 0.03), ("system", 0.02)]


def test_budget_1(roles):
    assert picks(select("internal_data", 1, roles)) == [("system", 0.55)]


def test_reason_names_new_and_already_covered_techniques(roles):
    first, second = select("edge_web", 2, roles)
    assert set(first.new_techniques) == {"T1046", "T1059", "T1078", "T1105", "T1110"}
    assert second.new_techniques == ["T1595"] and second.already_covered == ["T1110"]
    assert "T1595" in second.reason and "T1110" in second.reason


def test_tie_is_broken_by_layer_order_deterministically():
    r = {"coverage": {"network": ["T1046"], "system": ["T1548"], "software": ["T1595"], "data": ["T1552"]},
         "roles": {"flat": {"T1046": .25, "T1548": .25, "T1595": .25, "T1552": .25,
                            "T1059": 0, "T1078": 0, "T1105": 0, "T1110": 0}}}
    roles = load_roles(None, data=r)
    assert [p.layer for p in select("flat", 4, roles)] == ["network", "system", "software", "data"]


# --- validation ---------------------------------------------------------------
def _base():
    import yaml
    return yaml.safe_load(ROLES.read_text())


@pytest.mark.parametrize("mutate,msg", [
    (lambda d: d["roles"]["edge_web"].__setitem__("T1595", 0.5), "sum"),
    (lambda d: d["roles"]["edge_web"].__setitem__("T9999", 0.0), "T9999"),
    (lambda d: d["roles"]["edge_web"].pop("T1552"), "T1552"),
    (lambda d: d["roles"]["edge_web"].__setitem__("T1110", -0.1), "negative"),
    (lambda d: d["coverage"].__setitem__("kernel", ["T1046"]), "kernel"),
    (lambda d: d["coverage"]["data"].append("T1234"), "T1234"),
    (lambda d: d["coverage"].pop("data"), "data"),
])
def test_invalid_roles_file_is_rejected(mutate, msg):
    d = _base()
    mutate(d)
    with pytest.raises(RolesError, match=msg):
        load_roles(None, data=d)


def test_unknown_role_and_bad_budget(roles):
    with pytest.raises(RolesError, match="unknown role"):
        select("mainframe", 2, roles)
    for b in (0, 5):
        with pytest.raises(RolesError, match="budget"):
            select("edge_web", b, roles)


def test_missing_roles_file(tmp_path):
    with pytest.raises(RolesError):
        load_roles(tmp_path / "nope.yaml")


# --- mirage-select CLI ----------------------------------------------------------
def test_cli_text_output(capsys):
    assert main(["--role", "edge_web", "--roles", str(ROLES)]) == 0
    out = capsys.readouterr().out
    assert "1. network" in out and "0.65" in out and "2. software" in out and "0.30" in out
    assert "not official MITRE" in out


def test_cli_json_output(capsys):
    assert main(["--role", "internal_data", "--roles", str(ROLES), "--json"]) == 0
    d = json.loads(capsys.readouterr().out)
    assert [(p["layer"], round(p["score"], 6)) for p in d["picks"]] == [("system", 0.55), ("data", 0.30)]
    assert d["role"] == "internal_data" and d["budget"] == 2


def test_cli_unknown_role_exit_code(capsys):
    assert main(["--role", "mainframe", "--roles", str(ROLES)]) != 0
    assert "unknown role" in capsys.readouterr().err
