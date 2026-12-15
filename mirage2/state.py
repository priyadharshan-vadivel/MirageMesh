"""Atomic state file and the single rotation lock."""
from __future__ import annotations

import contextlib
import errno
import fcntl
import json
import os
import tempfile
import time
from pathlib import Path


class StateError(RuntimeError):
    pass


class LockBusy(RuntimeError):
    pass


def atomic_write_text(path, text: str, mode: int = 0o600) -> None:
    """temp file in the same folder -> fsync -> os.replace -> fsync folder."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=path.parent)
    try:
        with os.fdopen(fd, "w") as fh:
            fh.write(text)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp, mode)
        os.replace(tmp, path)
    except BaseException:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(tmp)
        raise
    dfd = os.open(path.parent, os.O_RDONLY)
    try:
        os.fsync(dfd)
    finally:
        os.close(dfd)


class StateStore:
    def __init__(self, path):
        self.path = Path(path)
        self.lock_path = self.path.with_name(self.path.name + ".lock")

    def exists(self) -> bool:
        return self.path.exists()

    def load(self) -> dict:
        try:
            return json.loads(self.path.read_text())
        except FileNotFoundError:
            raise StateError(f"no state at {self.path}; run 'mirage-rotate init' first") from None
        except ValueError as exc:
            # never silently reset: a corrupt state file needs a human
            raise StateError(f"state file {self.path} is corrupt: {exc}") from exc

    def save(self, state: dict) -> None:
        text = json.dumps(state, indent=2, sort_keys=True) + "\n"
        atomic_write_text(self.path, text, 0o600)

    @contextlib.contextmanager
    def lock(self, timeout: float = 30.0):
        self.lock_path.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(self.lock_path, os.O_RDWR | os.O_CREAT, 0o600)
        deadline = time.monotonic() + max(0.0, timeout)
        try:
            while True:
                try:
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    break
                except OSError as exc:
                    if exc.errno not in (errno.EAGAIN, errno.EACCES):
                        raise
                    if time.monotonic() >= deadline:
                        raise LockBusy("another rotation is running") from None
                    time.sleep(0.05)
            yield
        finally:
            os.close(fd)   # closing releases the flock
