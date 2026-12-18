"""Wazuh boundary: stringified source_port (seen live in T15) and fake-admin template packaging."""

import json
import tomllib
from pathlib import Path

import pytest

from mirage_mesh.pipeline.pipeline import AlertPipeline, Result

ROOT = Path(__file__).parents[2]
FIXTURES = sorted((ROOT / "tests" / "fixtures" / "wazuh").glob("*.json"))
pytestmark = pytest.mark.skipif(not FIXTURES, reason="no captured Wazuh AR messages")


class Sink:
    def __init__(self) -> None:
        self.notified: list[str] = []

    def notify(self, event: object, message: str) -> None:
        self.notified.append(message)


def _with_port(port: object) -> str:
    doc = json.loads(FIXTURES[0].read_text(encoding="utf-8"))
    doc["parameters"]["alert"]["data"]["mirage_mesh"]["source_port"] = port
    return json.dumps(doc)


def test_string_port_from_wazuh_is_accepted_as_int() -> None:
    sink = Sink()
    res = AlertPipeline([sink], lambda line: None).handle(_with_port("10479"))
    assert isinstance(res, Result) and res.event is not None and res.notified, res.reason
    assert res.event.source_port == 10479


@pytest.mark.parametrize("bad", ["70000", "-1", "10479x", " 22", "", "1e3"])
def test_bad_string_port_is_still_dropped(bad: str) -> None:
    res = AlertPipeline([Sink()], lambda line: None).handle(_with_port(bad))
    assert isinstance(res, Result) and res.event is None


def test_fake_admin_template_is_packaged() -> None:
    cfg = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    data = cfg["tool"]["setuptools"]["package-data"]["mirage_mesh"]
    assert "decoys/fake_admin/templates/*.html" in data
    assert (ROOT / "src" / "mirage_mesh" / "decoys" / "fake_admin" / "templates" / "login.html").is_file()
