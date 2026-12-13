"""Wazuh contract check, in two halves (T14).

    python scripts/lab_contract.py export  --out results/contract_events.jsonl
        corpus -> real adapters/emitter format -> one envelope line per event (+ .manifest.json)
    python scripts/lab_contract.py compare --events results/contract_events.jsonl --logtest results/logtest.jsonl
        compare what live wazuh-logtest returned (deploy/lab/wazuh_logtest.py) with the Python evaluator,
        and record the R7 behaviour for critical events (does 100210 alone fire; which MITRE tags survive).
Nothing here asserts agreement in advance; it only reports measured differences.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from mirage_mesh.evaluation.corpus import read_jsonl  # noqa: E402
from mirage_mesh.evaluation.drive import ChainDriver  # noqa: E402
from mirage_mesh.evaluation.rule_eval import RuleSet, layer_technique_sets, load_rules  # noqa: E402


def export(out: Path) -> int:
    drv = ChainDriver()
    lines: list[str] = []
    manifest: list[dict[str, Any]] = []
    for obs in read_jsonl(ROOT / "corpora" / "attack" / "attack.jsonl"):
        for ev in drv.inject(obs["layer"], obs["raw"] if obs["layer"] != "network" else obs["raw"]):
            lines.append(json.dumps(ev.to_envelope(), separators=(",", ":"), sort_keys=True))
            manifest.append({"obs": obs["id"], "layer": obs["layer"], "severity": ev.severity})
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
    out.with_suffix(".manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    print(f"{len(lines)} events -> {out}")
    return 0


def _real_rule(resp: dict[str, Any]) -> dict[str, Any] | None:
    data = resp.get("response", {}).get("data", {})
    out = data.get("output") if isinstance(data, dict) else None
    rule = out.get("rule") if isinstance(out, dict) else None
    return rule if isinstance(rule, dict) else None


def compare(events: Path, logtest: Path) -> int:
    rs = RuleSet.load()
    layer_sets = layer_technique_sets(load_rules())
    ev_lines = [x for x in events.read_text(encoding="utf-8").splitlines() if x]
    manifest = json.loads(events.with_suffix(".manifest.json").read_text(encoding="utf-8"))
    results = {r["line"]: r for r in map(json.loads, logtest.read_text(encoding="utf-8").splitlines())}
    rows: list[dict[str, Any]] = []
    for n, line in enumerate(ev_lines, 1):
        py_all = rs.matches(line)
        py = rs.pick_deepest(py_all)
        real = _real_rule(results.get(n, {}))
        real_id = int(real["id"]) if real and "id" in real else None
        real_mitre = sorted((real or {}).get("mitre", {}).get("id", [])) if real else []
        layer = manifest[n - 1]["layer"]
        rows.append({
            "line": n, "layer": layer, "severity": manifest[n - 1]["severity"],
            "python_all": sorted(m.rule_id for m in py_all), "python_deepest": py.rule_id if py else None,
            "real": real_id, "real_level": real.get("level") if real else None, "real_mitre": real_mitre,
            "real_mitre_covers_layer_set": bool(real) and set(layer_sets.get(layer, ())) <= set(real_mitre),
        })
    total = len(rows)
    same = sum(r["real"] == r["python_deepest"] for r in rows)
    crit = [r for r in rows if r["severity"] == "critical"]
    summary = {
        "events": total, "logtest_answered": sum(r["real"] is not None for r in rows),
        "real_rule_equals_python_deepest": same,
        "critical_events": len(crit),
        "critical_real_rule_100210": sum(r["real"] == 100210 for r in crit),
        "critical_also_alerts_layer_rule": sum(r["real"] in (100201, 100202, 100203, 100204) for r in crit),
        "critical_real_mitre_nonempty": sum(bool(r["real_mitre"]) for r in crit),
        "critical_real_mitre_covers_layer_set": sum(r["real_mitre_covers_layer_set"] for r in crit),
        "label": "VirtualBox on WSL2 hypervisor (Wazuh 4.14.x; correctness check, not a timing result)",
    }
    out = ROOT / "docs" / "data" / "lab_contract.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps({"summary": summary, "rows": rows}, indent=1, sort_keys=True), encoding="utf-8")
    print(json.dumps(summary, indent=1))
    mism = [r for r in rows if r["real"] != r["python_deepest"]]
    for r in mism[:15]:
        print("MISMATCH", r)
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    e = sub.add_parser("export")
    e.add_argument("--out", default=str(ROOT / "results" / "contract_events.jsonl"))
    c = sub.add_parser("compare")
    c.add_argument("--events", required=True)
    c.add_argument("--logtest", required=True)
    a = ap.parse_args(argv)
    return export(Path(a.out)) if a.cmd == "export" else compare(Path(a.events), Path(a.logtest))


if __name__ == "__main__":
    sys.exit(main())
