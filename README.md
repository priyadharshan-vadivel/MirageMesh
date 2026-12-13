# Mirage Mesh RI

Reference implementation of *Mirage Mesh: A Multi-Layer Cyber Deception Framework for Linux
Environments*. See `docs/PLAN.md` (source of truth) and `CLAUDE.md` (working rules, task status).

    python -m venv .venv && .venv/Scripts/pip install -e ".[dev]"
    pytest && ruff check . && mypy

Rebuild the reproduction report from stored measurements (no re-measuring):

    python scripts/rebuild_report.py docs/data/results_wsl2_ext4.json --also docs/data/results_windows_ntfs.json \
        --probe docs/data/fsync_probe.json --out docs/reproduction.md

Re-measure: `python scripts/run_eval.py --repeats 3`; fsync diagnostic: `python scripts/fsync_probe.py --repo-dir <dir> --out <json>`.
