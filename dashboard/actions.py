"""The four dashboard buttons. Fixed commands only: no argument ever comes from the browser."""
from __future__ import annotations

import json
import subprocess
import urllib.error
import urllib.request

TIMEOUT = 60
ACTIONS = {
    "visit": "Visit decoy page",
    "rotate": "Rotate decoys now",
    "attack": "SIMULATED ATTACK",
    "reset": "Reset demo",
}


def _tail(text: str, n: int = 600) -> str:
    text = (text or "").strip()
    return text[-n:]


def _run(stack, *args: str) -> dict:
    cmd = stack.rotate_cmd(*args)
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=TIMEOUT, stdin=subprocess.DEVNULL)
    except subprocess.TimeoutExpired:
        return {"ok": False, "error": f"command timed out after {TIMEOUT}s", "output": ""}
    except OSError as e:
        return {"ok": False, "error": f"could not run command: {e}", "output": ""}
    if r.returncode != 0:
        return {"ok": False, "error": f"command failed (exit {r.returncode}): {_tail(r.stderr or r.stdout)}",
                "output": _tail(r.stdout)}
    return {"ok": True, "output": _tail(r.stdout)}


def _visit(stack) -> dict:
    try:
        state = json.loads((stack.home / "state.json").read_text())
        route = state["layers"]["software"]["active"]["route"]
    except (OSError, ValueError, KeyError, TypeError):
        return {"ok": False, "error": "no software decoy yet (state.json missing); try Reset demo", "output": ""}
    url = f"http://127.0.0.1:{stack.web_port}{route}"
    try:
        with urllib.request.urlopen(url, timeout=5) as resp:
            code = resp.status
    except urllib.error.HTTPError as e:
        code = e.code
    except OSError as e:
        return {"ok": False, "error": f"web decoy did not answer: {e}", "output": ""}
    return {"ok": code == 200, "output": f"GET {route} -> HTTP {code}",
            **({} if code == 200 else {"error": f"unexpected HTTP {code}"})}


def run_action(name: str, stack) -> dict:
    """Run one allow-listed action; always returns {ok, title, output, [error]}."""
    if name not in ACTIONS:
        return {"ok": False, "title": name[:40], "error": "unknown action", "output": ""}
    if name == "visit":
        res = _visit(stack)
    elif name == "rotate":
        res = _run(stack, "rotate", "--reason", "manual")
    elif name == "attack":
        res = _run(stack, "simulate-attack", "honeytoken")
    else:
        try:
            stack.reset()
            res = {"ok": True, "output": "demo reset to generation 1"}
        except (RuntimeError, OSError, subprocess.SubprocessError) as e:
            res = {"ok": False, "error": f"reset failed: {e}", "output": ""}
    res["title"] = ACTIONS[name]
    return res
