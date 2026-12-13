"""Contract test against REAL captured Wazuh active-response messages (skips until fixtures exist)."""

import json
from pathlib import Path

import pytest

from mirage_mesh.evaluation.wazuh_standin import make_ar_message
from mirage_mesh.pipeline.pipeline import AlertPipeline, Result

FIXTURES = sorted((Path(__file__).parents[1] / "fixtures" / "wazuh").glob("*.json"))
pytestmark = pytest.mark.skipif(not FIXTURES, reason="no captured Wazuh AR messages yet (run the lab, T14 capture step)")


class Sink:
    def __init__(self) -> None:
        self.notified: list[str] = []

    def notify(self, event: object, message: str) -> None:
        self.notified.append(message)


@pytest.mark.parametrize("fixture", FIXTURES, ids=lambda p: p.name)
def test_real_message_passes_the_pipeline(fixture: Path) -> None:
    sink = Sink()
    res = AlertPipeline([sink], lambda line: None).handle(fixture.read_text(encoding="utf-8"))
    assert isinstance(res, Result) and res.event is not None and res.notified, res.reason


@pytest.mark.parametrize("fixture", FIXTURES, ids=lambda p: p.name)
def test_standin_has_same_top_level_shape_as_real_message(fixture: Path) -> None:
    real = json.loads(fixture.read_text(encoding="utf-8"))
    stand = json.loads(make_ar_message({"data": {"mirage_mesh": {}}}))
    assert set(stand) <= set(real), f"stand-in has keys real Wazuh lacks: {set(stand) - set(real)}"
    assert set(stand["parameters"]) <= set(real["parameters"])
    assert "mirage_mesh" in real["parameters"]["alert"]["data"]
