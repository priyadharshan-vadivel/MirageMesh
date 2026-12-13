# Mirage Mesh RI

Reference implementation of *Mirage Mesh: A Multi-Layer Cyber Deception Framework for Linux
Environments*. See `docs/PLAN.md` (source of truth) and `CLAUDE.md` (working rules, task status).

    python -m venv .venv && .venv/Scripts/pip install -e ".[dev]"
    pytest && ruff check . && mypy
