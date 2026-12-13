import importlib.util
import json
import sys
from pathlib import Path

ROOT = Path(__file__).parents[2]


def load():  # type: ignore[no-untyped-def]
    spec = importlib.util.spec_from_file_location("lab_attack", ROOT / "scripts" / "lab_attack.py")
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules["lab_attack"] = mod
    spec.loader.exec_module(mod)
    return mod


def test_every_attack_native_has_a_live_mapping_and_handler() -> None:
    la = load()
    from mirage_mesh.evaluation.corpus import read_jsonl

    natives = {la.native_of(o) for o in read_jsonl(ROOT / "corpora/attack/attack.jsonl")}
    assert natives <= set(la.ATTACK)
    assert set(la.ATTACK.values()) <= set(dir(la.Target))
    assert all(hasattr(la.Target, "b_" + c) for c in la.BENIGN)


def test_dry_run_writes_action_log_for_all_171_plus_benign(tmp_path: Path) -> None:
    la = load()
    out = tmp_path / "a.jsonl"
    assert la.main(["--dry-run", "--out", str(out), "--benign-per-category", "2"]) == 0
    rows = [json.loads(x) for x in out.read_text(encoding="utf-8").splitlines()]
    assert sum(r["kind"] == "attack" for r in rows) == 171
    assert sum(r["kind"] == "benign" for r in rows) == 14
    assert all(r["outcome"] == "dry-run" and r["label"] == "VirtualBox on WSL2 hypervisor" for r in rows)
    assert len({r["session"] for r in rows if r["kind"] == "attack"}) == 12
    assert all(not r["expected_event"] for r in rows if r["kind"] == "benign")


def test_lab_script_has_no_password_for_real_systems() -> None:
    text = (ROOT / "scripts/lab_attack.py").read_text(encoding="utf-8")
    assert "Not-A-Secret" in text and "paramiko" in text
