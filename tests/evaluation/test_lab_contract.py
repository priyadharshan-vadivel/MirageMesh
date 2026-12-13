import importlib.util
import json
import sys
from pathlib import Path

ROOT = Path(__file__).parents[2]


def load():  # type: ignore[no-untyped-def]
    spec = importlib.util.spec_from_file_location("lab_contract", ROOT / "scripts" / "lab_contract.py")
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules["lab_contract"] = mod
    spec.loader.exec_module(mod)
    return mod


def test_export_gives_one_valid_line_per_attack_event(tmp_path: Path) -> None:
    lc = load()
    out = tmp_path / "e.jsonl"
    assert lc.main(["export", "--out", str(out)]) == 0
    lines = out.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 171
    assert all("mirage_mesh" in json.loads(x) for x in lines)
    assert len(json.loads(out.with_suffix(".manifest.json").read_text(encoding="utf-8"))) == 171
