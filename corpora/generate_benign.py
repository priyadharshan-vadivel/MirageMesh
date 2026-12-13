"""Regenerate corpora/benign/benign.jsonl (seeded; see corpora/design.toml)."""

from mirage_mesh.evaluation.corpus import ROOT, generate_benign, write_jsonl

write_jsonl(ROOT / "corpora" / "benign" / "benign.jsonl", generate_benign())
