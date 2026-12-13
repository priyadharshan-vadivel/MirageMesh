"""Rebuild docs/reproduction.md from stored results.json files (no re-measurement).

    python scripts/rebuild_report.py PRIMARY_results.json [--also OTHER_results.json ...] [--probe docs/fsync_probe.json] --out docs/reproduction.md
"""

import argparse
import json
from pathlib import Path

from mirage_mesh.evaluation.report import build_report


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("primary")
    ap.add_argument("--also", nargs="*", default=[])
    ap.add_argument("--probe")
    ap.add_argument("--out", required=True)
    a = ap.parse_args()
    d = json.loads(Path(a.primary).read_text(encoding="utf-8"))
    others = [json.loads(Path(p).read_text(encoding="utf-8")) for p in a.also]
    probe = json.loads(Path(a.probe).read_text(encoding="utf-8")) if a.probe else None
    report = build_report(d["runs"], d["bench"], d["env"], d["tests"], d["lines"], others, probe)
    Path(a.out).write_text(report, encoding="utf-8", newline="\n")


if __name__ == "__main__":
    main()
