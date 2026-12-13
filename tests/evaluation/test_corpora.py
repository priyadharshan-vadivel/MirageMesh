import json
import re
import tomllib
from pathlib import Path

import pytest

from mirage_mesh.emitter import Emitter
from mirage_mesh.evaluation import corpus
from mirage_mesh.evaluation.corpus import (
    PAPER_LAYERS,
    PAPER_SEVERITY,
    check_design,
    generate_attack,
    generate_benign,
    load_design,
    read_jsonl,
    write_jsonl,
)
from mirage_mesh.evaluation.drive import ChainDriver
from mirage_mesh.kb.loader import default_kb
from mirage_mesh.schema import vocab

ROOT = Path(__file__).parents[2]
ATTACK = generate_attack()
BENIGN = generate_benign()


def test_attack_counts_match_paper_design() -> None:
    assert len(ATTACK) == 171
    layers = {k: sum(o["layer"] == k for o in ATTACK) for k in vocab.LAYERS}
    sev = {k: sum(o["expected"]["severity"] == k for o in ATTACK) for k in ("medium", "high", "critical")}
    assert layers == PAPER_LAYERS == {"network": 65, "system": 65, "software": 27, "data": 14}
    assert sev == PAPER_SEVERITY == {"medium": 26, "high": 66, "critical": 79}
    assert len({o["session"] for o in ATTACK}) == 12
    assert [o["id"] for o in ATTACK] == [f"A-{i:04d}" for i in range(1, 172)]


def test_attack_covers_every_action_stage_technique() -> None:
    kb = default_kb()
    assert {o["expected"]["action"] for o in ATTACK} == {a for _, a, _ in kb.items()}
    assert {o["expected"]["stage"] for o in ATTACK} == set(vocab.STAGES)
    assert len({t for o in ATTACK for t in o["expected"]["techniques"]}) == 8


def test_benign_counts() -> None:
    assert len(BENIGN) == 1050
    cats = {c: sum(o["category"] == c for o in BENIGN) for c in load_design()["benign"]["counts"]}
    assert set(cats.values()) == {150} and len(cats) == 7
    assert all(o["expected"] == {"event": False} for o in BENIGN)


def test_design_check_fails_loudly_on_drift() -> None:
    counts = dict(load_design()["attack"]["counts"])
    check_design(counts, default_kb())
    with pytest.raises(ValueError):
        check_design({**counts, "ssh_connect": counts["ssh_connect"] + 1}, default_kb())
    with pytest.raises(ValueError):
        check_design({k: v for k, v in counts.items() if k != "file_read"}, default_kb())
    with pytest.raises(ValueError):
        check_design({**counts, "invented": 1}, default_kb())


def test_only_rfc5737_addresses() -> None:
    blob = "\n".join(json.dumps(o) for o in (*ATTACK, *BENIGN))
    ips = set(re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", blob))
    assert ips and all(ip.startswith(("192.0.2.", "198.51.100.", "203.0.113.")) for ip in ips), sorted(ips)


def test_generation_is_seeded_and_byte_stable(tmp_path: Path) -> None:
    a1, a2 = tmp_path / "a1.jsonl", tmp_path / "a2.jsonl"
    write_jsonl(a1, generate_attack())
    write_jsonl(a2, generate_attack())
    assert a1.read_bytes() == a2.read_bytes()
    assert b"\r" not in a1.read_bytes()
    other = load_design() | {"seed": 1}
    assert generate_attack(other) != ATTACK


def test_committed_corpus_files_are_current() -> None:
    assert read_jsonl(ROOT / "corpora/attack/attack.jsonl") == ATTACK
    assert read_jsonl(ROOT / "corpora/benign/benign.jsonl") == BENIGN


def test_each_attack_observation_yields_exactly_the_expected_event() -> None:
    d = ChainDriver()
    for o in ATTACK:
        evs = d.inject(o["layer"], o["raw"])
        assert len(evs) == 1, o["id"]
        e, x = evs[0], o["expected"]
        assert (e.decoy_type, e.event_action, e.severity, e.kill_chain_stage, list(e.mitre_techniques)) == (
            x["decoy_type"], x["action"], x["severity"], x["stage"], x["techniques"]), o["id"]


def test_benign_observations_yield_no_event_and_write_nothing(tmp_path: Path) -> None:
    d = ChainDriver(Emitter(tmp_path / "logs"))
    for o in BENIGN:
        assert d.inject(o["layer"], o["raw"]) == [], o["id"]
    assert not (tmp_path / "logs").exists() or not any((tmp_path / "logs").iterdir())


def test_no_action_names_outside_kb_and_design() -> None:
    """Rule: action names live only in the KB (and the corpus design data / tests)."""
    names = [a for _, a, _ in default_kb().items()]
    pat = re.compile(r"\b(" + "|".join(names) + r")\b")
    files = [*(ROOT / "src").rglob("*.py"), *(ROOT / "corpora").glob("*.py"), *(ROOT / "scripts").glob("*.py")]
    hits = [f"{f.relative_to(ROOT)}:{i}" for f in files for i, ln in enumerate(f.read_text(encoding="utf-8").splitlines(), 1)
            if pat.search(ln) and "scripts/gen_kb_doc" not in f.as_posix()]
    assert hits == []


def test_design_file_actions_are_kb_actions() -> None:
    design = tomllib.loads((ROOT / "corpora" / "design.toml").read_text(encoding="utf-8"))
    assert set(design["attack"]["counts"]) == {a for _, a, _ in default_kb().items()}
    assert corpus.ACCOUNT == "backup-admin"
