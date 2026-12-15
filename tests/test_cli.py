"""M2: the mirage-rotate command line."""
import json

import pytest

from mirage2.cli import main


@pytest.fixture
def cli(tmp_path, capsys):
    home = tmp_path / "home"
    cfg = tmp_path / "mirage.yaml"
    cfg.write_text("host: node1\nrotation:\n  retire_grace_seconds: 0\n  jitter_fraction: 0.0\n"
                   "web:\n  verify_url: null\n")

    def run(*args):
        code = main(["--config", str(cfg), "--home", str(home), *args])
        out = capsys.readouterr()
        return code, out.out + out.err
    return run


def test_init_and_status(cli):
    code, out = cli("init", "--role", "edge_web")
    assert code == 0 and "generation 1" in out and "backend=sim" in out
    code, out = cli("status")
    assert code == 0
    assert "backend=sim" in out and "generation: 1" in out
    for l in ("network", "system", "software", "data"):
        assert f"{l}-g0001" in out


def test_status_json(cli):
    cli("init", "--role", "edge_web")
    code, out = cli("status", "--json")
    st = json.loads(out)
    assert st["generation"] == 1 and st["backend"] == "sim"
    assert all(v["monitored"] for v in st["layers"].values())


def test_status_before_init_is_an_error(cli):
    code, out = cli("status")
    assert code != 0 and "init" in out


def test_show_hides_passwords_unless_reveal(cli, tmp_path):
    cli("init", "--role", "edge_web")
    state = json.loads((tmp_path / "home" / "state.json").read_text())
    pw = state["layers"]["network"]["active"]["credentials"][0]["password"]
    code, out = cli("show", "network")
    assert code == 0 and pw not in out and "********" in out and "backend=sim" in out
    assert state["layers"]["network"]["active"]["banner"] in out
    code, out = cli("show", "network", "--reveal")
    assert pw in out


def test_show_each_layer(cli, tmp_path):
    cli("init", "--role", "edge_web")
    state = json.loads((tmp_path / "home" / "state.json").read_text())
    _, out = cli("show", "system")
    for a in state["layers"]["system"]["active"]["accounts"]:
        assert a["name"] in out
    assert "sys-check" in out and "deploy-key" in out and "admin-service" in out  # pool shown
    _, out = cli("show", "software")
    assert state["layers"]["software"]["active"]["route"] in out
    _, out = cli("show", "data")
    assert state["layers"]["data"]["active"]["path"] in out and "exists: yes" in out
    assert state["layers"]["data"]["active"]["content"].splitlines()[1] not in out


def test_rotate_all_and_one_layer(cli):
    cli("init", "--role", "edge_web")
    code, out = cli("rotate", "--reason", "manual")
    assert code == 0 and "generation 2" in out
    code, out = cli("rotate", "--layer", "data", "--reason", "manual")
    assert code == 0 and "generation 3" in out
    _, out = cli("status")
    assert "network-g0002" in out and "data-g0003" in out


def test_rotate_requires_reason(cli):
    cli("init", "--role", "edge_web")
    with pytest.raises(SystemExit):
        cli("rotate")


def test_failed_rotation_exit_code(cli, tmp_path):
    cli("init", "--role", "edge_web")
    status = tmp_path / "home" / "sandbox" / "audit" / "status.json"
    status.write_text('{"enabled": 2}')
    code, out = cli("rotate", "--reason", "manual")
    assert code == 1 and "FAILED" in out and "locked" in out


def test_run_interval_raises_generation(cli):
    cli("init", "--role", "edge_web")
    code, out = cli("run", "--interval", "1", "--count", "2")
    assert code == 0
    _, out = cli("status")
    assert "generation: 3" in out


def test_linux_backend_is_refused(cli):
    code, out = cli("init", "--role", "edge_web", "--backend", "linux")
    assert code != 0 and "M6" in out


def test_events_command(cli):
    cli("init", "--role", "edge_web")
    code, out = cli("events")
    assert code == 0 and "0 events" in out


def test_status_lists_layers_in_layer_order(cli):
    cli("init", "--role", "edge_web")
    _, out = cli("status")
    pos = [out.index(f"{l}-g0001") for l in ("network", "system", "software", "data")]
    assert pos == sorted(pos)


# ---------------------------------------------------------------- M3
def test_simulate_attack_is_labelled_and_writes_only_a_sandbox_audit_record(cli, tmp_path):
    cli("init", "--role", "edge_web")
    audit = tmp_path / "home" / "sandbox" / "audit" / "audit.log"
    before = audit.read_text().count("\n")
    code, out = cli("simulate-attack", "honeytoken")
    assert code == 0
    assert "SIMULATED ATTACK" in out and "backend=sim" in out
    lines = audit.read_text().splitlines()[before:]
    assert any('key="mirage_g0001"' in l for l in lines)
    # it writes the raw audit record only; the collector turns it into an alert
    _, ev_out = cli("events")
    assert "0 events" in ev_out


def test_watch_once_turns_simulated_attack_into_critical_rotation(cli):
    cli("init", "--role", "edge_web")
    cli("simulate-attack", "honeytoken")
    code, out = cli("watch", "--once")
    assert code == 0 and "honeytoken_access" in out and "critical" in out
    assert "evidence" in out and "generation 2" in out
    _, st = cli("status")
    assert "data-g0002" in st and "network-g0001" in st


def test_watch_once_merges_repeated_attacks(cli):
    cli("init", "--role", "edge_web")
    for _ in range(10):
        cli("simulate-attack", "honeytoken")
    code, out = cli("watch", "--once")
    assert code == 0 and out.count("MERGED") == 9
    _, st = cli("status")
    assert "generation: 2" in st


def test_simulate_attack_refused_on_linux_backend(cli, tmp_path):
    cli("init", "--role", "edge_web")
    state = tmp_path / "home" / "state.json"
    import json as _j
    s = _j.loads(state.read_text())
    s["backend"] = "linux"
    state.write_text(_j.dumps(s))
    code, out = cli("simulate-attack", "honeytoken")
    assert code != 0


def test_events_tail_zero_prints_only_the_count(cli):
    cli("init", "--role", "edge_web")
    cli("simulate-attack", "honeytoken")
    cli("watch", "--once")
    code, out = cli("events", "--tail", "0")
    assert code == 0 and "1 events" in out and "honeytoken_access" not in out


# ---------------------------------------------------------------- Ctrl-C
@pytest.mark.parametrize("cmd,target", [
    (["run", "--interval", "1"], "mirage2.rotation.triggers.run_loop"),
    (["watch"], "mirage2.collector.run_collector"),
])
def test_ctrl_c_exits_130_so_calling_scripts_stop(cli, monkeypatch, cmd, target):
    """A Ctrl-C must not look like success (exit 0), or demo.sh carries on after it."""
    cli("init", "--role", "edge_web")
    def interrupted(*a, **k):
        raise KeyboardInterrupt
    monkeypatch.setattr(target, interrupted)
    code, out = cli(*cmd)
    assert code == 130


def test_ctrl_c_on_serve_exits_130(cli, monkeypatch):
    import werkzeug.serving
    def interrupted(self, *a, **k):
        raise KeyboardInterrupt
    monkeypatch.setattr(werkzeug.serving.BaseWSGIServer, "serve_forever", interrupted)
    code, _ = cli("serve", "--port", "0")
    assert code == 130
