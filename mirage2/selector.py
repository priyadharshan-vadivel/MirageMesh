"""ATT&CK-based decoy selection by host role (section 8): greedy coverage.

1. Score each layer as the sum of the weights of the techniques it covers that
   are NOT covered yet.
2. Pick the highest score (ties: layer order network, system, software, data).
3. Mark its techniques as covered. Repeat until the budget is used.

The weights in config/roles.yaml are our own starting values, not MITRE figures.
"""
from __future__ import annotations

import argparse
import json
import math
import sys
from dataclasses import asdict, dataclass
from pathlib import Path

import yaml

from . import schema

DEFAULT_ROLES = "config/roles.yaml"
DISCLAIMER = ("weights are our starting values from config/roles.yaml, not official MITRE figures; "
              "method inspired by Zambianco et al. (2025)")


class RolesError(ValueError):
    pass


@dataclass
class Roles:
    coverage: dict
    weights: dict
    default_budget: int = 2


@dataclass
class Pick:
    rank: int
    layer: str
    score: float
    new_techniques: list
    already_covered: list
    reason: str


def load_roles(path, data=None) -> Roles:
    if data is None:
        try:
            data = yaml.safe_load(Path(path).read_text())
        except FileNotFoundError:
            raise RolesError(f"roles file not found: {path}") from None
        except yaml.YAMLError as exc:
            raise RolesError(f"roles file {path} is not valid YAML: {exc}") from None
    if not isinstance(data, dict) or "coverage" not in data or "roles" not in data:
        raise RolesError("roles file needs 'coverage' and 'roles'")
    vocab = set(schema.TECHNIQUES)
    coverage = data["coverage"]
    for layer in coverage:
        if layer not in schema.LAYERS:
            raise RolesError(f"coverage: unknown layer {layer!r}")
    for layer in schema.LAYERS:
        if layer not in coverage:
            raise RolesError(f"coverage: layer {layer!r} missing")
        bad = set(coverage[layer]) - vocab
        if bad:
            raise RolesError(f"coverage.{layer}: techniques not in the schema vocabulary: {sorted(bad)}")
    weights = {}
    for role, w in data["roles"].items():
        if not isinstance(w, dict):
            raise RolesError(f"role {role}: weights must be a mapping")
        if set(w) - vocab:
            raise RolesError(f"role {role}: techniques not in the schema vocabulary: {sorted(set(w) - vocab)}")
        if vocab - set(w):
            raise RolesError(f"role {role}: missing weights for {sorted(vocab - set(w))}")
        if any(float(v) < 0 for v in w.values()):
            raise RolesError(f"role {role}: negative weight")
        total = sum(float(v) for v in w.values())
        if not math.isclose(total, 1.0, abs_tol=1e-6):
            raise RolesError(f"role {role}: weights sum to {total:.4f}, must sum to 1")
        weights[role] = {k: float(v) for k, v in w.items()}
    return Roles({l: list(coverage[l]) for l in schema.LAYERS}, weights, int(data.get("default_budget", 2)))


def select(role: str, budget: int, roles: Roles) -> list[Pick]:
    if role not in roles.weights:
        raise RolesError(f"unknown role {role!r}; known: {', '.join(sorted(roles.weights))}")
    if not 1 <= budget <= len(schema.LAYERS):
        raise RolesError(f"budget must be between 1 and {len(schema.LAYERS)}")
    w = roles.weights[role]
    covered, remaining, picks = set(), list(schema.LAYERS), []
    while remaining and len(picks) < budget:
        def score(layer):
            return round(sum(w[t] for t in roles.coverage[layer] if t not in covered), 9)
        best = max(remaining, key=lambda l: (score(l), -schema.LAYERS.index(l)))
        new = [t for t in roles.coverage[best] if t not in covered]
        already = [t for t in roles.coverage[best] if t in covered]
        s = score(best)
        reason = ("adds " + ", ".join(f"{t} ({w[t]:.2f})" for t in new) if new else "adds no new technique")
        if already:
            reason += "; already covered: " + ", ".join(already)
        picks.append(Pick(len(picks) + 1, best, s, new, already, reason))
        covered |= set(new)
        remaining.remove(best)
    return picks


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="mirage-select", description="choose decoy layers for a host role")
    p.add_argument("--role", required=True)
    p.add_argument("--budget", type=int, help="number of decoy layers allowed (default from roles file)")
    p.add_argument("--roles", default=DEFAULT_ROLES)
    p.add_argument("--json", action="store_true")
    args = p.parse_args(argv)
    try:
        roles = load_roles(args.roles)
        budget = args.budget or roles.default_budget
        result = select(args.role, budget, roles)
    except RolesError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    w = roles.weights[args.role]
    covered = set().union(*(set(x.new_techniques) for x in result))
    uncovered = sorted(set(w) - covered)
    if args.json:
        print(json.dumps({"role": args.role, "budget": budget, "picks": [asdict(x) for x in result],
                          "uncovered": {t: w[t] for t in uncovered}, "note": DISCLAIMER}, indent=2))
        return 0
    print(f"role={args.role} budget={budget}")
    for x in result:
        print(f"  {x.rank}. {x.layer:9s} score {x.score:.2f}  {x.reason}")
    if uncovered:
        print("  uncovered: " + ", ".join(f"{t} ({w[t]:.2f})" for t in uncovered))
    print(f"  note: {DISCLAIMER}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
