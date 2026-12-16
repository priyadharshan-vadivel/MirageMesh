"""Project-level facts for the presentation pages, read from real project files.

Nothing here is typed in by hand except the Phase I table, which is copied from the Phase I
reproduction report (dashboard/phase1_results.json) and carries its source.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

from .stack import ROOT

# architecture box -> source files (existence is checked at runtime, never assumed)
SOURCES = {
    "selector": ["mirage2/selector.py", "config/roles.yaml"],
    "engine": ["mirage2/rotation/engine.py"],
    "network": ["mirage2/rotation/network.py", "mirage2/backends/sim.py"],
    "system": ["mirage2/rotation/system.py", "mirage2/backends/sim.py"],
    "software": ["mirage2/web.py", "mirage2/rotation/software.py"],
    "data": ["mirage2/rotation/data.py", "mirage2/backends/sim.py"],
    "alert": ["mirage2/schema.py"],
    "validate": ["mirage2/pipeline.py"],
    "store": ["mirage2/sinks.py", "mirage2/pipeline.py"],
    "trigger": ["mirage2/rotation/triggers.py", "mirage2/collector.py", "mirage2/evidence.py"],
    "containment": ["mirage2/response/"],       # empty placeholder folder today
    "wazuh": ["wazuh/"],                        # empty placeholder folder today
    "multihost": [],
}


def _text(path: Path) -> str | None:
    try:
        return path.read_text(errors="replace")
    except OSError:
        return None


def _passed(path: Path) -> int | None:
    t = _text(path)
    m = re.findall(r"(\d+) passed", t or "")
    return int(m[-1]) if m else None


def results(root: Path = ROOT) -> dict:
    res = root / "results"
    out: dict = {"tests": {}, "saved_demo": None}
    for key, name in (("m2", "m2_pytest_output.txt"), ("m4", "m4_pytest_output.txt"),
                      ("final", "final_pytest_output.txt")):
        n = _passed(res / name)
        out["tests"][key] = {"passed": n, "file": f"results/{name}"}
    demo = _text(res / "final_demo_output.txt")
    if demo:
        rot = re.findall(r"^\s+\S+ (init|rotate)\s+ok=True generation=(\d+) reason='([^']*)'", demo, re.M)
        merged = re.findall(r"\+ (\d+) Critical alerts merged", demo)
        out["saved_demo"] = {
            "file": "results/final_demo_output.txt",
            "rotations": len(rot), "last_generation": int(rot[-1][1]) if rot else None,
            "merged": int(merged[-1]) if merged else None,
            "reasons": [r[2].split(" event=")[0] for r in rot],
        }
    return out


def _cells(line: str) -> list[str]:
    return [c.strip() for c in line.strip().strip("|").split("|")]


def status(root: Path = ROOT) -> dict:
    """Real / Simulated / Planned columns from the table in REVIEW_NOTES.md section 6."""
    text = _text(root / "REVIEW_NOTES.md") or ""
    m = re.search(r"^## 6\..*?\n(.*?)(?=^###? |\Z)", text, re.M | re.S)
    cols = {"real": [], "simulated": [], "planned": []}
    if not m:
        return {"columns": cols, "source": "REVIEW_NOTES.md section 6", "found": False}
    for line in m.group(1).splitlines():
        if not line.startswith("|") or set(line.replace("|", "").strip()) <= {"-", " "}:
            continue
        cells = _cells(line)
        if len(cells) != 4 or cells[0] == "Area":
            continue
        area = re.sub(r"\s*\(M\d+(, WP\d+|, M\d+)*\)|\s*\(M\d.*?\)", "", cells[0]).strip()
        for key, cell in zip(("real", "simulated", "planned"), cells[1:]):
            if cell and cell not in ("–", "-"):
                cols[key].append({"area": area, "text": cell.replace("`", "")})
    return {"columns": cols, "source": "REVIEW_NOTES.md section 6", "found": True}


def phase1() -> dict:
    return json.loads((Path(__file__).with_name("phase1_results.json")).read_text())


def sources(root: Path = ROOT) -> dict:
    return {k: [{"path": p, "exists": (root / p).exists()} for p in v] for k, v in SOURCES.items()}


def change_summary(layer: str, rec) -> str | None:
    """One safe line describing an old/new decoy record from rotation.jsonl (no secrets)."""
    if not isinstance(rec, dict):
        return None
    if layer == "network":
        return f"{rec.get('banner')} | port {rec.get('port')} | {rec.get('hostname')}"
    if layer == "system":
        acc = rec.get("accounts") or []
        return "account " + ", ".join(str(a.get("name")) if isinstance(a, dict) else str(a) for a in acc)
    if layer == "software":
        return f"page {rec.get('route')} ({rec.get('template')})"
    if layer == "data":
        return f"file {rec.get('path')}"
    return None


def static_payload(stack=None) -> dict:
    payload = {"results": results(), "status": status(), "phase1": phase1(), "sources": sources()}
    if stack is not None:
        payload["selector"] = stack.selector_full(("edge_web", "internal_data", "ssh_bastion"))
    return payload
