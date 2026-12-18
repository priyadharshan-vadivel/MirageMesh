import json
import os
from pathlib import Path

from mirage_mesh.adapters.base import normalize
from mirage_mesh.adapters.data_auditd import DataAuditdAdapter
from mirage_mesh.adapters.run import Tailer, main
from mirage_mesh.adapters.system_authlog import AuthLogAdapter
from mirage_mesh.adapters.tail import Follower
from mirage_mesh.config import Settings, load_settings

SAMPLES = Path(__file__).parents[2] / "corpora" / "samples"
CFG = Path(__file__).parents[2] / "config" / "mirage_mesh.example.toml"


def settings(tmp: Path, **kw: object) -> Settings:
    base = load_settings(CFG)
    from dataclasses import replace

    return replace(base, log_dir=tmp / "logs", state_dir=tmp / "state", **kw)  # type: ignore[arg-type]


def test_follower_holds_partial_line_and_resumes(tmp_path: Path) -> None:
    log = tmp_path / "a.log"
    log.write_bytes(b"one\ntw")
    f = Follower(log, tmp_path / "s.json")
    assert f.poll() == ["one"]
    f.commit()
    with open(log, "ab") as fh:
        fh.write(b"o\nthree\n")
    assert f.poll() == ["two", "three"]
    f.commit()
    assert Follower(log, tmp_path / "s.json").poll() == []  # offset persisted across restarts


def test_follower_uncommitted_lines_are_redelivered(tmp_path: Path) -> None:
    log = tmp_path / "a.log"
    log.write_bytes(b"x\n")
    f = Follower(log, tmp_path / "s.json")
    assert f.poll() == ["x"]
    assert Follower(log, tmp_path / "s.json").poll() == ["x"]  # crash before commit: at-least-once


def test_follower_survives_rotation_and_truncation(tmp_path: Path) -> None:
    log = tmp_path / "a.log"
    log.write_bytes(b"old1\nold2\n")
    f = Follower(log, tmp_path / "s.json")
    f.poll()
    f.commit()
    os.replace(log, tmp_path / "a.log.1")
    log.write_bytes(b"new1\n")
    assert f.poll() == ["new1"]
    f.commit()
    log.write_bytes(b"n\n")  # truncated: smaller than saved offset
    assert f.poll() == ["n"]


def test_follower_missing_file_is_quiet(tmp_path: Path) -> None:
    assert Follower(tmp_path / "none.log", tmp_path / "s.json").poll() == []


def test_network_tailer_emits_and_drops_garbage(tmp_path: Path) -> None:
    src = tmp_path / "cowrie.json"
    lines = [(SAMPLES / "cowrie/reference" / n).read_text(encoding="utf-8").strip() for n in
             ("session_connect.json", "malformed.json", "login_failed.json", "bad_port.json")]
    src.write_text("\n".join(lines) + "\n", encoding="utf-8")
    t = Tailer("network", settings(tmp_path, cowrie_log=str(src)))
    read, emitted = t.step()
    assert read == 4 and emitted >= 2
    out = (tmp_path / "logs" / "network-ssh-cowrie-01.jsonl").read_text(encoding="utf-8").splitlines()
    assert len(out) == emitted and all("mirage_mesh" in json.loads(x) for x in out)
    assert t.step() == (0, 0)


def test_system_tailer_ubuntu2404_forms(tmp_path: Path) -> None:
    text = (SAMPLES / "authlog/reference/ubuntu2404_forms.log").read_text(encoding="utf-8")
    ad = AuthLogAdapter()
    results = [normalize(ad, line) for line in text.splitlines()]
    assert results[0] is not None and results[0].username == "backup-admin"  # NOT-in-sudoers sudo form
    assert results[1] is None  # session for root opened BY the account is not the account's session
    assert results[2] is not None and results[2].username == "backup-admin"
    assert results[3] is None  # lookalike backup-admin2


def test_enriched_audit_record_is_parsed(tmp_path: Path) -> None:
    text = (SAMPLES / "auditd/reference/enriched_ubuntu2404.log").read_text(encoding="utf-8")
    ev = normalize(DataAuditdAdapter(), text)
    assert ev is not None
    assert (ev.details["auid"], ev.details["uid"], ev.details["euid"]) == (1000, 1001, 1002)  # uppercase names ignored
    assert ev.details["path"] == "/opt/backup/.aws/credentials"


def test_data_tailer_groups_and_flushes(tmp_path: Path) -> None:
    src = tmp_path / "audit.log"
    block = (SAMPLES / "auditd/reference/honeytoken_read.log").read_text(encoding="utf-8")
    src.write_text(block, encoding="utf-8")  # no EOE: flushed after the quiet spell
    t = Tailer("data", settings(tmp_path, audit_log=str(src)))
    total = 0
    for _ in range(5):
        total += t.step()[1]
    assert total == 1


def test_main_once(tmp_path: Path) -> None:
    cfg = tmp_path / "c.toml"
    text = CFG.read_text(encoding="utf-8").replace("/var/log/mirage-mesh", (tmp_path / "l").as_posix())
    cfg.write_text(text.replace("[paths]", f'[paths]\nstate_dir = "{(tmp_path / "st").as_posix()}"'), encoding="utf-8")
    assert main(["system", "--config", str(cfg), "--once"]) == 0
