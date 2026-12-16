"""M1: atomic state file and rotation lock."""
import json
import os
import stat

import pytest

from mirage2.state import LockBusy, StateError, StateStore


def test_roundtrip_and_no_temp_files_left(tmp_path):
    s = StateStore(tmp_path / "state.json")
    assert not s.exists()
    s.save({"generation": 3})
    assert s.load() == {"generation": 3}
    assert sorted(p.name for p in tmp_path.iterdir()) == ["state.json"]


def test_state_file_is_private(tmp_path):
    s = StateStore(tmp_path / "state.json")
    s.save({"a": 1})
    assert stat.S_IMODE(os.stat(s.path).st_mode) == 0o600


def test_corrupt_state_is_an_error_not_a_reset(tmp_path):
    p = tmp_path / "state.json"
    p.write_text("{not json")
    with pytest.raises(StateError):
        StateStore(p).load()


def test_save_replaces_atomically(tmp_path, monkeypatch):
    s = StateStore(tmp_path / "state.json")
    s.save({"generation": 1})
    # simulate a crash during the write of the temp file: the old state must survive
    real_dump = json.dumps
    monkeypatch.setattr("mirage2.state.json.dumps", lambda *a, **k: (_ for _ in ()).throw(OSError("disk")))
    with pytest.raises(OSError):
        s.save({"generation": 2})
    monkeypatch.setattr("mirage2.state.json.dumps", real_dump)
    assert s.load() == {"generation": 1}


def test_lock_is_exclusive(tmp_path):
    a = StateStore(tmp_path / "state.json")
    b = StateStore(tmp_path / "state.json")
    with a.lock(timeout=0):
        with pytest.raises(LockBusy):
            with b.lock(timeout=0):
                pass
    with b.lock(timeout=0):
        pass
