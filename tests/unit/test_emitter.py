import json
import os
import subprocess
import sys
import threading
from pathlib import Path

import pytest

from mirage_mesh.emitter import Emitter
from mirage_mesh.schema.errors import SchemaValidationError
from mirage_mesh.schema.event import DecoyAlertEvent


def ev(i: int = 0, layer: str = "network", typ: str = "fake_ssh", decoy_id: str = "net-01") -> DecoyAlertEvent:
    return DecoyAlertEvent(
        decoy_id=decoy_id, decoy_layer=layer, decoy_type=typ, event_action="a", severity="high", username=f"u{i}"
    )


def test_one_parseable_line_per_event(tmp_path: Path) -> None:
    em = Emitter(tmp_path / "logs")
    for i in range(3):
        em.append(ev(i))
    em.append(ev(9, "data", "honeytoken_file", "data-01"))
    lines = (tmp_path / "logs" / "net-01.jsonl").read_text().splitlines()
    assert [json.loads(x)["mirage_mesh"]["username"] for x in lines] == ["u0", "u1", "u2"]
    assert " " not in lines[0].split('"decoy_id"')[0]  # compact separators
    assert (tmp_path / "logs" / "data-01.jsonl").exists()  # one log per decoy_id


def test_concurrent_appends(tmp_path: Path) -> None:
    em = Emitter(tmp_path)
    ts = [threading.Thread(target=lambda k=k: [em.append(ev(k * 250 + j)) for j in range(250)]) for k in range(4)]
    [t.start() for t in ts]
    [t.join() for t in ts]
    lines = (tmp_path / "net-01.jsonl").read_text().splitlines()
    assert len(lines) == 1000
    assert len({json.loads(x)["mirage_mesh"]["username"] for x in lines}) == 1000


def test_fsync_called(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[int] = []
    real = os.fsync
    monkeypatch.setattr(os, "fsync", lambda fd: (calls.append(fd), real(fd))[1])
    Emitter(tmp_path).append(ev())
    assert len(calls) == 1


def test_event_survives_process_kill(tmp_path: Path) -> None:
    code = (
        "import os,sys\n"
        "from mirage_mesh.emitter import Emitter\n"
        "from mirage_mesh.schema.event import DecoyAlertEvent\n"
        "e=DecoyAlertEvent(decoy_id='k1',decoy_layer='network',decoy_type='fake_ssh',event_action='a',severity='high')\n"
        "Emitter(sys.argv[1]).append(e)\n"
        "os._exit(9)\n"
    )
    r = subprocess.run([sys.executable, "-c", code, str(tmp_path)], check=False)
    assert r.returncode == 9
    assert json.loads((tmp_path / "k1.jsonl").read_text())["mirage_mesh"]["decoy_id"] == "k1"


def test_invalid_event_not_written(tmp_path: Path) -> None:
    bad = ev()
    object.__setattr__(bad, "severity", "bogus")
    with pytest.raises(SchemaValidationError):
        Emitter(tmp_path).append(bad)
    assert not (tmp_path / "net-01.jsonl").exists()


@pytest.mark.parametrize("bad_id", ["../evil", "a/b", "a\\b", "..", ".hidden", "x" * 200, "a b"])
def test_unsafe_decoy_id_rejected(tmp_path: Path, bad_id: str) -> None:
    with pytest.raises(SchemaValidationError):
        Emitter(tmp_path / "logs").append(ev(decoy_id=bad_id))
    assert not (tmp_path / "evil.jsonl").exists()
