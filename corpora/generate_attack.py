"""Regenerate corpora/attack/attack.jsonl (seeded; see corpora/design.toml)."""

from mirage_mesh.evaluation.corpus import ROOT, generate_attack, write_jsonl

write_jsonl(ROOT / "corpora" / "attack" / "attack.jsonl", generate_attack())
