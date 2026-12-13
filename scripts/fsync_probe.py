"""fsync attribution probe (T13b). Diagnostic only: the emitter and its fsync are NOT changed
(fsync is part of the paper's method, Sec. VII-B).

Mirrors Emitter.append's I/O pattern: open in append mode, write one 300-byte line, flush, os.fsync, close
(the emitter opens and closes the file on every event). Runs 2,000 appends per case.

    python scripts/fsync_probe.py --repo-dir <dir on the repo's filesystem> --shm /dev/shm --out docs/fsync_probe.json
"""

import argparse
import json
import math
import os
import statistics
import time
from pathlib import Path


def mount_info(path: Path) -> str:
    real, best = str(path.resolve()), ("", "?")
    try:
        for ln in Path("/proc/mounts").read_text().splitlines():
            _, mnt, fstype = ln.split()[:3]
            if (real == mnt or real.startswith(mnt.rstrip("/") + "/")) and len(mnt) >= len(best[0]):
                best = (mnt, fstype)
    except OSError:
        return "unknown"
    return f"{best[1]} at {best[0]}"


def probe(directory: Path, do_fsync: bool, n: int = 2000, size: int = 300) -> dict[str, object]:
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / "probe.jsonl"
    path.unlink(missing_ok=True)
    line = ("x" * (size - 1) + "\n").encode()
    for _ in range(50):  # warm-up, unreported
        with open(path, "ab") as fh:
            fh.write(line)
            fh.flush()
            if do_fsync:
                os.fsync(fh.fileno())
    samples = []
    for _ in range(n):
        t = time.perf_counter_ns()
        with open(path, "ab") as fh:
            fh.write(line)
            fh.flush()
            if do_fsync:
                os.fsync(fh.fileno())
        samples.append((time.perf_counter_ns() - t) / 1000)  # microseconds
    path.unlink(missing_ok=True)
    s = sorted(samples)
    return {"dir": str(directory), "fs": mount_info(directory), "fsync": do_fsync, "n": n,
            "mean_us": statistics.fmean(samples), "median_us": statistics.median(samples),
            "p95_us": s[math.ceil(0.95 * n) - 1]}


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo-dir", required=True)
    ap.add_argument("--shm", default="/dev/shm")
    ap.add_argument("--out")
    a = ap.parse_args()
    repo, shm = Path(a.repo_dir), Path(a.shm) / "mirage_probe"
    cases = {
        "a_repo_dir_fsync": probe(repo, True),
        "b_tmpfs_fsync": probe(shm, True),
        "c_repo_dir_no_fsync": probe(repo, False),
    }
    for k, v in cases.items():
        print(f"{k:22s} mean {v['mean_us']:9.1f} us  p95 {v['p95_us']:9.1f} us  [{v['fs']}]")
    if a.out:
        Path(a.out).write_text(json.dumps(cases, indent=1), encoding="utf-8")


if __name__ == "__main__":
    main()
