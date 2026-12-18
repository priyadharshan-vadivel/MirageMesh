# Mirage Mesh RI

Reference implementation of the paper *Mirage Mesh: A Multi-Layer Cyber Deception Framework for Linux
Environments* (four decoys, one shared normaliser, one rule set, one alert pipeline, and the evaluation harness).
Everything beyond the paper is labelled EXTENSION. Measured results are shown beside the camera-ready paper's
values (ICSACS 2026).

## Quick start (Part A: no VMs, any OS)

```bash
git clone https://github.com/priyadharshan-vadivel/MirageMesh.git mirage-mesh && cd mirage-mesh
uv python install 3.14 && uv venv --python 3.14 .venv && uv pip install -e ".[dev,decoy]"
.venv/bin/python -m pytest -q          # Windows: .\.venv\Scripts\python -m pytest -q   (expect no failures; 276 passed on the lab host with captured logs present, and tests that need captured lab logs skip on a fresh clone)
.venv/bin/python scripts/run_eval.py   # Windows: .\.venv\Scripts\python scripts\run_eval.py
# the report: results/<timestamp>/report.md (the author's published one: docs/reproduction.md)
```
(`uv` is installed with one command; see the guide.)

## Documentation

| Read | For |
|---|---|
| [docs/DEPLOY.md](docs/DEPLOY.md) | **Start here.** Full step-by-step setup on a new machine: Part A (code + harness) and Part B (live lab), with expected results, troubleshooting, reset and safety rules |
| [docs/lab_setup.md](docs/lab_setup.md) | The live lab design (Vagrant + VirtualBox, Ubuntu 24.04), pinned versions and their verification status |
| [docs/reproduction.md](docs/reproduction.md) | The reproduction report: measured numbers next to the paper's, plus the live-lab validation (Section 8) |
| [docs/PLAN.md](docs/PLAN.md) | The approved plan (source of truth) |
| [docs/known_differences.md](docs/known_differences.md) | Where models and the live system differ |
| [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md) | Working rules and task status |
