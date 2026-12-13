"""Generate docs/knowledge_base.md from kb/knowledge_base.toml."""

from pathlib import Path

from mirage_mesh.kb.loader import default_kb

root = Path(__file__).resolve().parents[1]
rows = [
    "# Knowledge base (generated; edit kb/knowledge_base.toml, then run scripts/gen_kb_doc.py)",
    "",
    "PROVISIONAL (open question Q1).",
    "",
    "| Decoy type | Action | Native trigger | Class | Severity | Stage | Techniques |",
    "| --- | --- | --- | --- | --- | --- | --- |",
]
for t, a, e in default_kb().items():
    rows.append(
        f"| {t} | {a} | {e.native} | {e.action_class} | {e.severity} | {e.stage} | {', '.join(e.techniques)} |"
    )
(root / "docs" / "knowledge_base.md").write_text("\n".join(rows) + "\n", encoding="utf-8")
