"""Follow a growing log file: complete lines only, survives restarts and log rotation."""
from __future__ import annotations

import json
import os
from pathlib import Path

from .state import atomic_write_text

_FP_BYTES = 64


class LineFollower:
    def __init__(self, path, offset_path):
        self.path = Path(path)
        self.offset_path = Path(offset_path)
        self._load()

    def _load(self):
        try:
            d = json.loads(self.offset_path.read_text())
            self.inode, self.offset, self.fp = d["inode"], d["offset"], d["fp"]
        except (FileNotFoundError, ValueError, KeyError):
            self.inode, self.offset, self.fp = None, 0, ""

    def _save(self):
        atomic_write_text(self.offset_path, json.dumps(
            {"inode": self.inode, "offset": self.offset, "fp": self.fp}))

    def read_new(self) -> list[str]:
        try:
            st = os.stat(self.path)
        except FileNotFoundError:
            return []
        with open(self.path, "rb") as fh:
            head = fh.read(_FP_BYTES)
            fp = head[: min(len(head), self.offset, _FP_BYTES)].hex()
            # new file (rotated), shrunk (truncated), or rewritten with other content
            if st.st_ino != self.inode or st.st_size < self.offset or fp != self.fp:
                self.offset = 0
            fh.seek(self.offset)
            chunk = fh.read()
        end = chunk.rfind(b"\n")
        if end < 0:
            lines = []
        else:
            complete = chunk[: end + 1]
            self.offset += len(complete)
            lines = complete.decode("utf-8", "replace").splitlines()
        self.inode = st.st_ino
        self.fp = head[: min(len(head), self.offset, _FP_BYTES)].hex()
        self._save()
        return lines
