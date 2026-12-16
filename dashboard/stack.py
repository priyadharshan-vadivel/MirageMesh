"""Starts and stops what the dashboard needs: the real Flask web decoy and the collector.

Everything is the project's own commands (`mirage-rotate serve|init|watch`), sim backend,
127.0.0.1 only, no sudo, no shell. Child processes die with this process (PDEATHSIG).
"""
from __future__ import annotations

import ctypes
import json
import shutil
import signal
import socket
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BIN = Path(sys.executable).parent


def _die_with_parent():
    try:
        ctypes.CDLL("libc.so.6").prctl(1, signal.SIGKILL)   # PR_SET_PDEATHSIG
    except OSError:
        pass


def port_busy(port: int) -> bool:
    with socket.socket() as s:
        s.settimeout(0.5)
        return s.connect_ex(("127.0.0.1", port)) == 0


def port_owner(port: int) -> str:
    """Best effort: name the program using a port (no sudo; only our own processes are named)."""
    try:
        out = subprocess.run(["ss", "-ltnp", f"sport = :{port}"], capture_output=True, text=True, timeout=5).stdout
        lines = out.strip().splitlines()[1:]
        return lines[0].split()[-1] if lines else "unknown program"
    except (OSError, subprocess.SubprocessError):
        return "unknown program"


class Stack:
    def __init__(self, run_dir: Path, web_port: int):
        self.run_dir = Path(run_dir)
        self.home = self.run_dir / "home"
        self.cfg = self.run_dir / "dashboard.yaml"
        self.web_port = web_port
        self.serve: subprocess.Popen | None = None
        self.watch: subprocess.Popen | None = None
        # PR_SET_PDEATHSIG is tied to the *thread* that spawned the child, so every child is
        # spawned from this one long-lived thread (an HTTP request thread would end and kill it).
        self._spawner = ThreadPoolExecutor(max_workers=1, thread_name_prefix="spawner")

    # -- helpers ------------------------------------------------------------
    def rotate_cmd(self, *args: str) -> list[str]:
        return [str(BIN / "mirage-rotate"), "--config", str(self.cfg), *args]

    def _write_config(self):
        self.run_dir.mkdir(parents=True, exist_ok=True)
        self.cfg.write_text(
            f"home: {self.home}\nbackend: sim\n"
            "rotation:\n  interval_seconds: 20\n  jitter_fraction: 0.05\n  retire_grace_seconds: 0\n"
            f"web:\n  bind: 127.0.0.1\n  port: {self.web_port}\n  verify_url: http://127.0.0.1:{self.web_port}\n")

    def _spawn(self, args: list[str], log: str) -> subprocess.Popen:
        logf = open(self.run_dir / log, "wb")
        return self._spawner.submit(
            lambda: subprocess.Popen(self.rotate_cmd(*args), stdout=logf, stderr=subprocess.STDOUT,
                                     stdin=subprocess.DEVNULL, preexec_fn=_die_with_parent, cwd=ROOT)).result()

    @staticmethod
    def _stop(p: subprocess.Popen | None):
        if p is None or p.poll() is not None:
            return
        p.terminate()
        try:
            p.wait(timeout=5)
        except subprocess.TimeoutExpired:
            p.kill()
            p.wait()

    def _wait(self, test, seconds: float, what: str):
        end = time.time() + seconds
        while time.time() < end:
            if test():
                return
            time.sleep(0.1)
        raise RuntimeError(f"timed out waiting for {what}")

    def _web_up(self) -> bool:
        try:
            urllib.request.urlopen(f"http://127.0.0.1:{self.web_port}/", timeout=1).close()
            return True
        except urllib.error.HTTPError:
            return True          # any HTTP answer means the server is up
        except OSError:
            return False

    # -- lifecycle ----------------------------------------------------------
    def start(self):
        """Clean state -> web decoy -> generation 1 (role edge_web) -> collector."""
        self._write_config()
        shutil.rmtree(self.home, ignore_errors=True)
        self.home.mkdir(parents=True)
        self.serve = self._spawn(["serve"], "serve.log")
        self._wait(self._web_up, 15, "the web decoy")
        r = subprocess.run(self.rotate_cmd("init", "--role", "edge_web"), capture_output=True, text=True,
                           timeout=60, cwd=ROOT)
        if r.returncode != 0:
            raise RuntimeError("init failed: " + (r.stderr or r.stdout).strip()[-300:])
        self.watch = self._spawn(["watch"], "watch.log")
        self._wait(lambda: "watching" in (self.run_dir / "watch.log").read_text(errors="replace"), 15,
                   "the collector")

    def stop(self):
        self._stop(self.watch)
        self._stop(self.serve)
        self.watch = self.serve = None

    def reset(self):
        self.stop()
        self.start()

    def healthy(self) -> dict:
        return {"web_decoy": bool(self.serve and self.serve.poll() is None),
                "collector": bool(self.watch and self.watch.poll() is None)}

    def selector_picks(self, roles) -> dict:
        out = {}
        for role in roles:
            r = subprocess.run([str(BIN / "mirage-select"), "--role", role, "--json"], capture_output=True,
                               text=True, timeout=30, cwd=ROOT)
            if r.returncode == 0:
                j = json.loads(r.stdout)
                out[role] = {"budget": j.get("budget"),
                             "picks": [{"layer": p["layer"], "score": p["score"], "reason": p["reason"]}
                                       for p in j.get("picks", [])],
                             "note": j.get("note")}
        return out

    def selector_full(self, roles) -> dict:
        """Real mirage-select output per role: the role budget, the chosen layers, and every
        layer ranked (run with --budget 4 so all four layers get their real score)."""
        out = {}
        for role in roles:
            def call(*extra):
                r = subprocess.run([str(BIN / "mirage-select"), "--role", role, "--json", *extra],
                                   capture_output=True, text=True, timeout=30, cwd=ROOT)
                return json.loads(r.stdout) if r.returncode == 0 else None
            base, full = call(), call("--budget", "4")
            if base and full:
                out[role] = {"budget": base["budget"], "selected": [p["layer"] for p in base["picks"]],
                             "ranking": [{"layer": p["layer"], "score": p["score"], "reason": p["reason"]}
                                         for p in full["picks"]],
                             "note": base.get("note")}
        return out
