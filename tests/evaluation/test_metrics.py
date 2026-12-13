import pytest

from mirage_mesh.evaluation import metrics as m
from mirage_mesh.schema.event import DecoyAlertEvent


def ev(layer: str, typ: str, sev: str, stage: str | None = "discovery") -> DecoyAlertEvent:
    return DecoyAlertEvent(decoy_id="d", decoy_layer=layer, decoy_type=typ, event_action="a", severity=sev,
                           kill_chain_stage=stage)


def mix(n_medium: int, n_high: int, n_crit: int) -> list[DecoyAlertEvent]:
    return ([ev("network", "fake_ssh", "medium")] * n_medium + [ev("network", "fake_ssh", "high")] * n_high
            + [ev("network", "fake_ssh", "critical")] * n_crit)


def test_id_paper_mix_26_66_79() -> None:
    assert m.interaction_depth(mix(26, 66, 79)) == pytest.approx(125.1 / 171)
    assert round(m.interaction_depth(mix(26, 66, 79)), 3) == 0.732


def test_coverage() -> None:
    evs = [ev("network", "fake_ssh", "high", "reconnaissance"), ev("data", "honeytoken_file", "critical", "collection")]
    assert m.layer_coverage(evs) == 0.5
    assert m.kill_chain_coverage(evs) == pytest.approx(2 / 7)
    assert m.layer_coverage([]) == 0.0


def test_nl_and_cap() -> None:
    assert m.normalized_latency([0.00088] * 3) == pytest.approx(0.00088)
    assert m.normalized_latency([5.0, 7.0], tau_s=1.0) == 1.0
    assert m.normalized_latency([0.5], tau_s=2.0) == 0.25


def test_fpr_and_rule_of_three() -> None:
    assert m.false_positive_rate(0, 1050) == 0.0
    assert m.false_positive_rate(21, 1050) == pytest.approx(0.02)
    assert round(m.rule_of_three_upper_bound(1050) * 100, 2) == 0.29


def test_dem_paper_values() -> None:
    assert m.dem(1, 1, 0.001, 0.732, 0.0) == pytest.approx(0.2 * (1 + 1 + 0.999 + 0.732 + 1))
    assert round(m.dem(1, 1, 0.001, 0.732, 0.0), 3) == 0.946


def test_dem_bounds_and_custom_weights() -> None:
    assert m.dem(0, 0, 1, 0, 1) == 0.0
    assert m.dem(1, 1, 0, 1, 0) == pytest.approx(1.0)
    assert m.dem(1, 0, 1, 0, 1, weights=(1, 0, 0, 0, 0)) == 1.0


@pytest.mark.parametrize("weights", [(0.2,) * 4, (0.5, 0.5, 0.5, 0, 0), (-0.2, 0.4, 0.4, 0.2, 0.2), (0.2, 0.2, 0.2, 0.2, 0.2000001)])
def test_bad_weights_rejected(weights: tuple[float, ...]) -> None:
    with pytest.raises(ValueError):
        m.dem(1, 1, 0, 1, 0, weights)


def test_undefined_cases_raise() -> None:
    with pytest.raises(ValueError):
        m.interaction_depth([])
    with pytest.raises(ValueError):
        m.normalized_latency([])
    with pytest.raises(ValueError):
        m.interaction_depth([ev("network", "fake_ssh", "low")])  # Q4
    with pytest.raises(ValueError):
        m.false_positive_rate(1, 0)
    with pytest.raises(ValueError):
        m.dem(1.5, 1, 0, 1, 0)
