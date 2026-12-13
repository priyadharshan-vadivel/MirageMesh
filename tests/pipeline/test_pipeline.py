import ast
import io
import json
from pathlib import Path

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from mirage_mesh.config import load_settings
from mirage_mesh.evaluation.rule_eval import RuleSet
from mirage_mesh.evaluation.wazuh_standin import make_alert, make_ar_message
from mirage_mesh.kb.loader import default_kb
from mirage_mesh.pipeline import handler
from mirage_mesh.pipeline.formatter import format_event
from mirage_mesh.pipeline.notifiers.console import ConsoleNotifier
from mirage_mesh.pipeline.notifiers.file import FileNotifier
from mirage_mesh.pipeline.pipeline import AlertPipeline
from mirage_mesh.schema.event import DecoyAlertEvent
from mirage_mesh.schema.vocab import TYPE_TO_LAYER

RULES = RuleSet.load()


def event_for(dtype: str, action: str, **kw: object) -> DecoyAlertEvent:
    e = default_kb().lookup(dtype, action)
    assert e is not None
    return DecoyAlertEvent(
        decoy_id="d1", decoy_layer=TYPE_TO_LAYER[dtype], decoy_type=dtype, event_action=action,
        severity=e.severity, kill_chain_stage=e.stage, mitre_techniques=e.techniques, **kw,  # type: ignore[arg-type]
    )


def ar(ev: DecoyAlertEvent) -> str:
    m = RULES.deepest(ev.to_envelope())
    assert m is not None
    return make_ar_message(make_alert(ev.to_payload(), m, schema_version=ev.schema_version))


class Rec:
    def __init__(self, fail: bool = False) -> None:
        self.calls: list[str] = []
        self.fail = fail

    def notify(self, event: DecoyAlertEvent, message: str) -> None:
        self.calls.append(message)
        if self.fail:
            raise RuntimeError("smtp down")


ALL = [(t, a) for t, a, _ in default_kb().items()]


@pytest.mark.parametrize("dtype_action", ALL, ids=[a for _, a in ALL])
def test_round_trip_preserves_event_for_every_action(dtype_action: tuple[str, str]) -> None:
    ev = event_for(*dtype_action, source_ip="192.0.2.9", source_port=22, username="u", details={"k": "v"})
    rec = Rec()
    res = AlertPipeline([rec]).handle(ar(ev))
    assert res.event == ev and res.notified and rec.calls == [res.message]
    assert (res.event.decoy_layer, res.event.event_action, res.event.mitre_techniques) == (
        ev.decoy_layer, ev.event_action, ev.mitre_techniques)


def test_identical_format_for_all_layers() -> None:
    msgs = [format_event(event_for(t, a)) for t, a in ALL]
    assert all(m.startswith("[") and " stage=" in m and " attack=" in m and " decoy=d1 " in m for m in msgs)


def test_notifier_failure_is_isolated() -> None:
    logs: list[str] = []
    bad, good = Rec(fail=True), Rec()
    res = AlertPipeline([bad, good], logs.append).handle(ar(event_for("fake_ssh", "ssh_command")))
    assert res.event is not None and res.notified is False
    assert len(good.calls) == 1  # later notifiers still run
    assert any("NOTIFY_FAILED" in x for x in logs)


@pytest.mark.parametrize("bad", [
    "", "not json", "[]", "{}", '{"command":"delete"}', '{"command":"add"}',
    '{"command":"add","parameters":{"alert":{"data":{"mirage_mesh":"x"}}}}',
    "[" * 100000,
])
def test_malformed_input_dropped_and_logged(bad: str) -> None:
    logs: list[str] = []
    rec = Rec()
    res = AlertPipeline([rec], logs.append).handle(bad)
    assert res.event is None and res.message is None and res.notified is False and res.reason
    assert rec.calls == [] and any(x.startswith("DROP") for x in logs)


def _with(ev: DecoyAlertEvent, **over: object) -> str:
    doc = json.loads(ar(ev))
    doc["parameters"]["alert"]["data"]["mirage_mesh"].update(over)
    return json.dumps(doc)


@pytest.mark.parametrize("over", [
    {"severity": "low"},                      # valid schema, inconsistent with KB
    {"event_action": "invented_action"},      # outside the decoy's closed action set
    {"mitre_techniques": ["T1003"]},
    {"decoy_layer": "network"},               # wrong layer for the type
    {"source_port": 99999},
    {"extra_field": 1},
])
def test_kb_inconsistent_or_invalid_events_are_dropped(over: dict[str, object]) -> None:
    rec = Rec()
    res = AlertPipeline([rec]).handle(_with(event_for("honeytoken_file", "file_read"), **over))
    assert res.event is None and rec.calls == []


def test_log_failure_does_not_break_pipeline() -> None:
    def boom(line: str) -> None:
        raise OSError("disk full")

    res = AlertPipeline([Rec()], boom).handle(ar(event_for("fake_ssh", "ssh_command")))
    assert res.event is not None and res.notified


def test_no_notifiers_means_not_notified() -> None:
    assert AlertPipeline([]).handle(ar(event_for("fake_ssh", "ssh_command"))).notified is False


def test_formatter_neutralises_control_characters() -> None:
    msg = format_event(event_for("fake_ssh", "ssh_command", username="a\nb\x1b[31m"))
    assert "\n" not in msg and "\x1b" not in msg


_json = st.recursive(
    st.none() | st.booleans() | st.integers() | st.text(max_size=20),
    lambda c: st.lists(c, max_size=4) | st.dictionaries(st.text(max_size=8), c, max_size=4),
    max_leaves=15,
)


@settings(max_examples=300, deadline=None)
@given(st.binary(max_size=300) | st.text(max_size=300) | _json.map(json.dumps))
def test_fuzzed_input_never_crashes_and_never_yields_invalid_event(data: object) -> None:
    res = AlertPipeline([Rec()]).handle(data)  # type: ignore[arg-type]
    assert res.event is None or isinstance(res.event, DecoyAlertEvent)


@settings(max_examples=200, deadline=None)
@given(st.sampled_from(["event_action", "severity", "source_port", "decoy_id", "mitre_techniques", "details"]), _json)
def test_fuzzed_field_values(field: str, value: object) -> None:
    res = AlertPipeline([Rec()]).handle(_with(event_for("fake_ssh", "ssh_command"), **{field: value}))
    if res.event is not None:  # only possible if the mutation left an event that is still valid and KB-consistent
        res.event.validate()


def test_handler_exit_zero_and_notifies(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    cfg = tmp_path / "c.toml"
    cfg.write_text(Path("config/mirage_mesh.example.toml").read_text().replace("/var/log/mirage-mesh", tmp_path.as_posix()))
    res = handler.run(io.StringIO(ar(event_for("fake_ssh", "ssh_command"))), str(cfg))
    assert res is not None and res.notified
    assert "ssh_command" in capsys.readouterr().out
    assert "ssh_command" in (tmp_path / "notifications.log").read_text()
    assert "ALERT" in (tmp_path / "orchestration.log").read_text()


def test_handler_survives_garbage_and_missing_config(tmp_path: Path) -> None:
    assert handler.run(io.StringIO("garbage"), None) is not None
    assert handler.run(io.StringIO("x"), str(tmp_path / "missing.toml")) is None


def test_example_config_loads_and_bad_weights_rejected(tmp_path: Path) -> None:
    s = load_settings("config/mirage_mesh.example.toml")
    assert s.account == "backup-admin" and s.weights == (0.2,) * 5 and s.tau_seconds == 1.0
    bad = tmp_path / "bad.toml"
    bad.write_text(Path("config/mirage_mesh.example.toml").read_text().replace("[0.2, 0.2, 0.2, 0.2, 0.2]", "[0.5, 0.5, 0.5, 0, 0]"))
    with pytest.raises(ValueError):
        load_settings(bad)


def test_notifiers_write(tmp_path: Path) -> None:
    ev = event_for("fake_ssh", "ssh_command")
    buf = io.StringIO()
    ConsoleNotifier(buf).notify(ev, "hello")
    FileNotifier(tmp_path / "sub" / "n.log").notify(ev, "hello")
    assert buf.getvalue() == "hello\n" and (tmp_path / "sub" / "n.log").read_text() == "hello\n"


def test_pipeline_never_uses_shell_or_eval() -> None:
    root = Path(__file__).parents[2] / "src" / "mirage_mesh" / "pipeline"
    banned_attrs = {"system", "popen", "run", "Popen", "call", "check_output", "check_call"}
    banned_names = {"eval", "exec", "compile", "__import__"}
    for f in root.rglob("*.py"):
        tree = ast.parse(f.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import | ast.ImportFrom):
                mods = [a.name for a in node.names] + [getattr(node, "module", None) or ""]
                assert not any(m.split(".")[0] in {"subprocess", "os_system", "shlex", "pickle"} for m in mods), f
            if isinstance(node, ast.Call):
                fn = node.func
                if isinstance(fn, ast.Name):
                    assert fn.id not in banned_names, f"{f.name}: call to {fn.id}"
                elif isinstance(fn, ast.Attribute):
                    assert fn.attr not in banned_attrs, f"{f.name}: call to {fn.attr}"
