"""Deception Effectiveness Metric and its components (paper Sec. VI, Eqs. 1-6), unchanged.

E = validated events of a run, L = deployed layers, S = the 7 reference stages.
Undefined cases (empty E for ID/NL, a "low" severity with no weight in Eq. 3 -- decision Q4)
raise ValueError instead of returning a number.
"""

from __future__ import annotations

import math
from collections.abc import Sequence

from mirage_mesh.schema import vocab
from mirage_mesh.schema.event import DecoyAlertEvent

SEVERITY_WEIGHT = {"medium": 0.25, "high": 0.60, "critical": 1.00}  # Eq. 3
DEFAULT_WEIGHTS = (0.2, 0.2, 0.2, 0.2, 0.2)


def layer_coverage(events: Sequence[DecoyAlertEvent], layers: Sequence[str] = vocab.LAYERS) -> float:
    """Eq. 1: share of deployed layers with at least one event."""
    return len({e.decoy_layer for e in events} & set(layers)) / len(layers)


def kill_chain_coverage(events: Sequence[DecoyAlertEvent], stages: Sequence[str] = vocab.STAGES) -> float:
    """Eq. 2: share of reference stages with at least one event."""
    return len({e.kill_chain_stage for e in events} & set(stages)) / len(stages)


def interaction_depth(events: Sequence[DecoyAlertEvent]) -> float:
    """Eq. 3: mean severity weight."""
    if not events:
        raise ValueError("ID is undefined for an empty event set")
    try:
        return sum(SEVERITY_WEIGHT[e.severity] for e in events) / len(events)
    except KeyError as exc:
        raise ValueError(f"severity {exc.args[0]!r} has no weight in Eq. 3 (open question Q4)") from exc


def normalized_latency(latencies_s: Sequence[float], tau_s: float = 1.0) -> float:
    """Eq. 4: min(1, mean detection-to-notification latency / tau)."""
    if not latencies_s:
        raise ValueError("NL is undefined for an empty event set")
    if tau_s <= 0 or any(d < 0 or math.isnan(d) for d in latencies_s):
        raise ValueError("tau must be positive and latencies non-negative")
    return min(1.0, sum(latencies_s) / (len(latencies_s) * tau_s))


def false_positive_rate(false_positives: int, benign_total: int) -> float:
    """Eq. 5: FP / (FP + TN) = FP / |B|."""
    if benign_total <= 0 or not 0 <= false_positives <= benign_total:
        raise ValueError("need 0 <= FP <= |B| and |B| > 0")
    return false_positives / benign_total


def dem(lc: float, kc: float, nl: float, id_: float, fpr: float, weights: Sequence[float] = DEFAULT_WEIGHTS) -> float:
    """Eq. 6: w1 LC + w2 KC + w3 (1-NL) + w4 ID + w5 (1-FPR); weights >= 0 and summing to 1."""
    if len(weights) != 5 or min(weights) < 0 or abs(sum(weights) - 1.0) > 1e-9:
        raise ValueError("weights must be 5 non-negative numbers summing to 1 (within 1e-9)")
    if not all(0.0 <= x <= 1.0 for x in (lc, kc, nl, id_, fpr)):
        raise ValueError("components must lie in [0, 1]")
    w1, w2, w3, w4, w5 = weights
    return w1 * lc + w2 * kc + w3 * (1 - nl) + w4 * id_ + w5 * (1 - fpr)


def rule_of_three_upper_bound(benign_total: int) -> float:
    """~95% upper bound on the FP rate when 0 false positives were observed in ``benign_total``."""
    return 3.0 / benign_total
