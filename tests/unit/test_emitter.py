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


def ev(i: int = 0, layer: str = "network", typ: str = "fake_ssh") -> DecoyAlertEvent:
    return DecoyAlertEvent(decoy_id=f"d{i}", decoy_layer=layer, decoy_type=typ, event_action="a", severity="high")


def test_one_parseable_line_per_event(tmp_path: Path) -> None:
    em = Emitter(tmp_path / "logs")
    for i in range(3):
        em.append(ev(i))
    em.append(ev(9, "data", "honeytoken_file"))
    lines = (tmp_path / "logs" / "network.jsonl").read_text().splitlines()
    assert [json.loads(x)["mirage_mesh"]["decoy_id"] for x in lines] == ["d0", "d1", "d2"]
    assert " " not in lines[0].split('"decoy_id"')[0]  # compact separators
    assert (tmp_path / "logs" / "data.jsonl").exists()


def test_concurrent_appends(tmp_path: Path) -> None:
    em = Emitter(tmp_path)
    ts = [threading.Thread(target=lambda k=k: [em.append(ev(k * 250 + j)) for j in range(250)]) for k in range(4)]
    [t.start() for t in ts]
    [t.join() for t in ts]
    lines = (tmp_path / "network.jsonl").read_text().splitlines()
    assert len(lines) == 1000
    assert len({json.loads(x)["mirage_mesh"]["decoy_id"] for x in lines}) == 1000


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
        "e=DecoyAlertEvent(decoy_id='k',decoy_layer='network',decoy_type='fake_ssh',event_action='a',severity='high')\n"
        "Emitter(sys.argv[1]).append(e)\n"
        "os._exit(9)\n"
    )
    r = subprocess.run([sys.executable, "-c", code, str(tmp_path)], check=False)
    assert r.returncode == 9
    assert json.loads((tmp_path / "network.jsonl").read_text())["mirage_mesh"]["decoy_id"] == "k"


def test_invalid_event_not_written(tmp_path: Path) -> None:
    bad = ev()
    object.__setattr__(bad, "severity", "bogus")
    with pytest.raises(SchemaValidationError):
        Emitter(tmp_path).append(bad)
    assert not (tmp_path / "network.jsonl").exists()
