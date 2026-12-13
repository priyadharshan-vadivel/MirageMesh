import ast
import json
from pathlib import Path
from typing import Any

import pytest

from mirage_mesh.adapters.base import Adapter, Context, normalize
from mirage_mesh.emitter import Emitter
from mirage_mesh.schema import vocab
from mirage_mesh.schema.errors import SchemaValidationError
from mirage_mesh.schema.event import DecoyAlertEvent


class FakeAdapter(Adapter):
    decoy_id = "network-ssh-cowrie-01"
    decoy_type = "fake_ssh"

    def parse_native(self, raw: object) -> Any | None:
        return json.loads(raw) if isinstance(raw, str) and raw.startswith("{") else None  # type: ignore[arg-type]

    def action_of(self, parsed: Any) -> str | None:
        return parsed.get("action")  # type: ignore[no-any-return]

    def extract_context(self, parsed: Any) -> Context:
        return {"source_ip": parsed["ip"], "source_port": parsed["port"], "username": parsed.get("user", "root")}


class Spy:
    def __init__(self) -> None:
        self.events: list[DecoyAlertEvent] = []

    def append(self, event: DecoyAlertEvent) -> None:
        self.events.append(event)


GOOD = json.dumps({"action": "ssh_login_failed", "ip": "203.0.113.7", "port": 51514})


def test_valid_observation_emits_kb_derived_event() -> None:
    spy = Spy()
    ev = normalize(FakeAdapter(), GOOD, spy)
    assert ev is not None and spy.events == [ev]
    assert (ev.decoy_layer, ev.severity, ev.kill_chain_stage, ev.mitre_techniques) == (
        "network", "high", "credential_access", ("T1110",))
    assert (ev.source_ip, ev.source_port, ev.username) == ("203.0.113.7", 51514, "root")


@pytest.mark.parametrize("raw", ["garbage", 42, "{}", json.dumps({"action": "not_in_kb", "ip": "x", "port": 1})])
def test_discarded_input_returns_none_and_writes_nothing(raw: object) -> None:
    spy = Spy()
    assert normalize(FakeAdapter(), raw, spy) is None
    assert spy.events == []


def test_invalid_event_raises_before_emit() -> None:
    spy = Spy()
    bad = json.dumps({"action": "ssh_login_failed", "ip": "x", "port": 70000})
    with pytest.raises(SchemaValidationError) as exc:
        normalize(FakeAdapter(), bad, spy)
    assert exc.value.field == "source_port" and spy.events == []


def test_emits_to_real_emitter_without_emitter_param_optional(tmp_path: Path) -> None:
    normalize(FakeAdapter(), GOOD, Emitter(tmp_path))
    assert (tmp_path / "network-ssh-cowrie-01.jsonl").read_text().count("\n") == 1
    assert normalize(FakeAdapter(), GOOD) is not None  # emitter is optional (dry run)


SRC = Path(__file__).parents[2] / "src" / "mirage_mesh"
FORBIDDEN = set(vocab.LAYERS) | set(vocab.DECOY_TYPES)


def _shared_modules() -> list[Path]:
    return [SRC / "emitter.py", SRC / "adapters" / "base.py", *sorted((SRC / "pipeline").rglob("*.py"))]


def _violations(source: str) -> list[str]:
    out: list[str] = []
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Constant) and isinstance(node.value, str) and node.value in FORBIDDEN:
            out.append(f"line {node.lineno}: hard-codes {node.value!r}")
        if isinstance(node, ast.If | ast.IfExp | ast.While | ast.Assert | ast.Compare):
            src = ast.unparse(node.test if not isinstance(node, ast.Compare) else node).lower()
            if "layer" in src or "decoy_type" in src:
                out.append(f"line {node.lineno}: branches on layer/type")
        if isinstance(node, ast.Match) and any(w in ast.unparse(node.subject) for w in ("layer", "type")):
            out.append(f"line {node.lineno}: match on layer/type")
    return out


@pytest.mark.parametrize("path", _shared_modules(), ids=lambda p: p.relative_to(SRC).as_posix())
def test_no_layer_or_type_branching_in_shared_tier(path: Path) -> None:
    """Rule 4: normalize(), the emitter and the pipeline never branch on decoy layer/type."""
    assert _violations(path.read_text(encoding="utf-8")) == []


@pytest.mark.parametrize("bad", [
    "x = 1 if event.decoy_layer == 'x' else 2",
    "if a.decoy_type: pass",
    "y = 'network'",
    "match e.decoy_layer:\n    case _: pass",
])
def test_branching_checker_detects_violations(bad: str) -> None:
    assert _violations(bad)
