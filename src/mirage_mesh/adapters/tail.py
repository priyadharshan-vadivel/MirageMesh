"""Rotation-safe log follower (FR-S2). Stdlib only; read-only on the followed file.

``poll()`` returns the complete new lines; ``commit()`` then persists the offset. A crash between
processing and commit re-delivers the lines (at-least-once, never silent loss). A trailing partial
line is held back until its newline arrives. A changed inode (rotation) or a file that became
smaller (truncation) restarts at offset 0 of the new file.
"""

from __future__ import annotations

import json
import os
from pathlib import Path

MAX_READ = 1 << 20  # bytes per poll


class Follower:
    def __init__(self, path: str | Path, state_file: str | Path) -> None:
        self.path = Path(path)
        self.state_file = Path(state_file)
        self._inode, self._offset = self._load()
        self._pending_inode, self._pending_offset = self._inode, self._offset

    def _load(self) -> tuple[int | None, int]:
        try:
            d = json.loads(self.state_file.read_text(encoding="utf-8"))
            return (int(d["inode"]), int(d["offset"]))
        except (OSError, ValueError, KeyError, TypeError):
            return (None, 0)

    def poll(self) -> list[str]:
        try:
            st = os.stat(self.path)
        except OSError:
            return []
        inode, offset = self._inode, self._offset
        if inode != st.st_ino or st.st_size < offset:
            inode, offset = st.st_ino, 0
        try:
            with open(self.path, "rb") as fh:
                fh.seek(offset)
                chunk = fh.read(MAX_READ)
        except OSError:
            return []
        end = chunk.rfind(b"\n")
        if end < 0:
            self._pending_inode, self._pending_offset = inode, offset
            if len(chunk) >= MAX_READ:  # an over-long line with no newline: skip it rather than stall
                self._pending_offset = offset + len(chunk)
            return []
        complete = chunk[: end + 1]
        self._pending_inode, self._pending_offset = inode, offset + len(complete)
        return [b.decode("utf-8", "replace") for b in complete.split(b"\n")[:-1]]

    def commit(self) -> None:
        self._inode, self._offset = self._pending_inode, self._pending_offset
        self.state_file.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.state_file.with_suffix(".tmp")
        tmp.write_text(json.dumps({"inode": self._inode, "offset": self._offset}), encoding="utf-8")
        os.replace(tmp, self.state_file)
