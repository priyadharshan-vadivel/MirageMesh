"""Run the harness (E1-E8) and write results/<timestamp>/{results.json,report.md}.

    python scripts/run_eval.py [--repeats 3] [--also results/<ts>/results.json ...] [--snapshot docs/reproduction.md]
"""

import argparse
import json
import re
import statistics
import subprocess
import sys
from datetime import datetime
from pathlib import Path

from mirage_mesh.evaluation.bench import run_bench
from mirage_mesh.evaluation.corpus import ROOT, read_jsonl
from mirage_mesh.evaluation.env import environment
from mirage_mesh.evaluation.harness import run_harness
from mirage_mesh.evaluation.report import build_report, source_lines


def count_tests() -> dict[str, object]:
    p = subprocess.run([sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider"], cwd=ROOT, capture_output=True, text=True)
    m = re.search(r"(\d+) passed", p.stdout)
    failed = re.search(r"(\d+) failed", p.stdout)
    return {"passed": int(m[1]) if m else 0, "failed": int(failed[1]) if failed else 0, "python": sys.version.split()[0]}


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--repeats", type=int, default=3)
    ap.add_argument("--also", nargs="*", default=[])
    ap.add_argument("--snapshot")
    ap.add_argument("--skip-tests", action="store_true")
    args = ap.parse_args()
    out = ROOT / "results" / datetime.now().strftime("%Y%m%d-%H%M%S")
    out.mkdir(parents=True)
    attack, benign = read_jsonl(ROOT / "corpora/attack/attack.jsonl"), read_jsonl(ROOT / "corpora/benign/benign.jsonl")
    env = environment(out)
    runs = [run_harness(attack, benign, out / f"run{i}") for i in range(args.repeats)]
    bench = run_bench(attack, out / "bench")
    tests = {"passed": 0, "failed": 0, "python": env["python"]} if args.skip_tests else count_tests()
    lines = source_lines()
    lat = [x["latency_ms"]["total"] for x in runs]
    summary = {"env": env, "mean_ms": statistics.fmean(x["mean"] for x in lat), "p95_ms": statistics.fmean(x["p95"] for x in lat),
               "bench": bench}  # lat = comparable totals (the paper's five stages)
    others = [json.loads(Path(p).read_text(encoding="utf-8")) for p in args.also]
    for r in runs:
        r.pop("latency_ns_total", None)
    (out / "results.json").write_text(json.dumps({**summary, "runs": runs, "tests": tests, "lines": lines}, indent=1), encoding="utf-8")
    report = build_report(runs, bench, env, tests, lines, others)
    (out / "report.md").write_text(report, encoding="utf-8")
    if args.snapshot:
        (ROOT / args.snapshot).write_text(report, encoding="utf-8")
    print(out)


if __name__ == "__main__":
    main()
