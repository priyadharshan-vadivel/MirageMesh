"""Tests for the review dashboard (EXTENSION, not part of the paper's method)."""
from __future__ import annotations

import json
import re
import socket
import threading
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path

import pytest

from dashboard import actions, data, project, server
from dashboard.stack import Stack

SECRETS = ["AKIAFAKEKEY123", "s3cr3tFAKEpw!", "BEGIN FAKE PRIVATE KEY"]


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def write_home(home: Path):
    (home / "logs").mkdir(parents=True)
    (home / "evidence" / "e1").mkdir(parents=True)
    state = {"backend": "sim", "generation": 3, "role": "edge_web", "host": "h",
             "last_rotation": {"action": "rotate", "at": "2026-01-01T00:00:00Z", "generation": 3,
                               "layers": ["data"], "reason": "critical:x"},
             "layers": {
                 "network": {"active": {"decoy_id": "network-g0003", "banner": "SSH-2.0-X", "hostname": "n1",
                                        "port": 2222, "credentials": [{"username": "u", "password": SECRETS[1]}]}},
                 "system": {"active": {"decoy_id": "system-g0003", "accounts": [
                     {"name": "deploy-key", "password_locked": True, "private_key": SECRETS[2]}]}},
                 "software": {"active": {"decoy_id": "software-g0003", "route": "/x", "template": "t"}},
                 "data": {"active": {"decoy_id": "data-g0003", "path": "/srv/a/credentials", "kind": "aws",
                                     "content": f"aws_access_key_id = {SECRETS[0]}"}}}}
    (home / "state.json").write_text(json.dumps(state))
    ev = {"timestamp": "2026-01-01T00:00:01Z", "severity": "critical", "layer": "data",
          "event_type": "honeytoken_access", "technique_id": "T1552", "decoy_id": "data-g0003",
          "source_ip": None, "details": {"user_agent": "<script>alert(1)</script>"}}
    (home / "logs" / "events.jsonl").write_text(json.dumps(ev) + "\n" + "not json\n")
    rot = [{"action": "init", "generation": 1, "reason": "init", "layers": ["data"], "ok": True, "ts": "t1"},
           {"action": "critical_merged", "layer": "data"}, {"action": "critical_merged", "layer": "data"},
           {"action": "rotate", "generation": 3, "reason": "critical:x", "layers": ["data"], "ok": True, "ts": "t3"}]
    (home / "logs" / "rotation.jsonl").write_text("\n".join(json.dumps(r) for r in rot) + "\n")
    (home / "evidence" / "e1" / "manifest.json").write_text(json.dumps(
        {"layer": "data", "attacked_decoy_id": "data-g0002", "captured_at": "c", "related_event_count": 2,
         "captured_before_rotation": True, "sha256": {"profile.json": "abc"}}))
    (home / "evidence" / "e1" / "profile.json").write_text(json.dumps({"secret": SECRETS[0]}))
    fs = home / "sandbox" / "fs" / "srv" / "a"
    fs.mkdir(parents=True)
    (fs / "credentials").write_text("fake")


# ---- data ------------------------------------------------------------------
def test_no_data_yet(tmp_path):
    s = data.collect(tmp_path / "missing")
    assert s["has_state"] is False and s["alerts"] == [] and s["rotations"] == [] and s["layers"] == {}


def test_collect_reads_real_files(tmp_path):
    write_home(tmp_path)
    s = data.collect(tmp_path)
    assert s["generation"] == 3 and s["backend"] == "sim"
    assert set(s["layers"]) == set(data.LAYERS)
    assert s["merged"] == 2 and s["rotation_total"] == 2
    assert s["rotations"][0]["generation"] == 3                # newest first
    assert s["alerts"][0]["severity"] == "critical"            # bad json line skipped
    assert s["evidence"][0]["related"] == 2
    assert s["layers"]["system"]["lines"] == ["account: deploy-key"]


def test_real_vs_simulated_labels(tmp_path):
    write_home(tmp_path)
    L = data.collect(tmp_path)["layers"]
    kinds = {k: {t["name"]: t["kind"] for t in v["tags"]} for k, v in L.items()}
    assert kinds["software"] == {"Web decoy": "REAL"}
    assert kinds["data"] == {"Honeytoken file": "REAL", "Audit watch (auditd)": "SIMULATED"}
    assert kinds["network"] == {"Cowrie logs": "SIMULATED"}
    assert kinds["system"] == {"Account + auth.log": "SIMULATED"}
    assert "file exists: yes" in L["data"]["lines"]


def test_secrets_never_leave(tmp_path):
    write_home(tmp_path)
    blob = json.dumps(data.collect(tmp_path))
    for secret in SECRETS:
        assert secret not in blob
    assert "password" not in blob.lower() and "private_key" not in blob


# ---- page ------------------------------------------------------------------
def test_page_is_offline_and_escapes():
    files = {n: (server.HERE / n).read_text() for n in ("index.html", "style.css", "app.js")}
    for name, text in files.items():
        assert "innerHTML" not in text and "eval(" not in text, name
        # no external file of any kind (the SVG xmlns namespace is not a download)
        assert not re.findall(r"""(?:src|href)\s*=\s*["']https?://""", text), name
        assert not re.findall(r"url\(\s*['\"]?https?:", text), name
        assert "@import" not in text and "fonts.googleapis" not in text, name
    html, js = files["index.html"], files["app.js"]
    assert "backend=" in html and "SIMULATED ATTACK" in html and "No data yet" in js
    assert re.findall(r'data-act="(\w+)"', html) == list(actions.ACTIONS)
    assert re.findall(r'<a href="#(\w+)"', html) == re.findall(r'<section class="slide[^"]*" id="(\w+)"', html)


def test_binds_loopback_only():
    assert server.BIND == "127.0.0.1"


# ---- HTTP layer with a fake stack -------------------------------------------
class FakeStack:
    web_port = 1
    home = Path("/nonexistent")

    def __init__(self):
        self.calls = []

    def rotate_cmd(self, *a):
        self.calls.append(a)
        return ["python3", "-c", "import sys; print('ran', sys.argv[1:]); sys.exit(0)", *a]

    def reset(self):
        self.calls.append(("reset",))

    def healthy(self):
        return {"web_decoy": True, "collector": True}

    def selector_full(self, roles):
        return {}


@pytest.fixture
def http(tmp_path):
    write_home(tmp_path)
    fake = FakeStack()
    app = server.App(tmp_path, {}, fake, port=0)
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), server.make_handler(app))
    app.port = httpd.server_port
    threading.Thread(target=httpd.serve_forever, daemon=True).start()

    def call(method, path, headers=None):
        req = urllib.request.Request(f"http://127.0.0.1:{app.port}{path}", method=method,
                                     headers={"Host": f"127.0.0.1:{app.port}", **(headers or {})})
        try:
            with urllib.request.urlopen(req, timeout=10) as r:
                return r.status, json.loads(r.read() or b"{}") if "json" in r.headers["Content-Type"] else r.read()
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read() or b"{}")
    yield call, fake, app
    httpd.shutdown()
    httpd.server_close()


def test_state_endpoint_and_page(http):
    call, _, _ = http
    code, body = call("GET", "/api/state")
    assert code == 200 and body["generation"] == 3 and body["processes"]["collector"] is True
    code, body = call("GET", "/")
    assert code == 200 and b"Mirage Mesh Phase II" in body


def test_foreign_host_rejected(http):
    call, _, _ = http
    assert call("GET", "/api/state", {"Host": "evil.example"})[0] == 403
    assert call("POST", "/api/action/rotate", {"Host": "evil.example", "X-Dashboard": "1"})[0] == 403


def test_post_needs_header_and_matching_origin(http):
    call, fake, app = http
    assert call("POST", "/api/action/rotate")[0] == 403
    assert call("POST", "/api/action/rotate", {"X-Dashboard": "1", "Origin": "http://evil.example"})[0] == 403
    assert fake.calls == []
    code, body = call("POST", "/api/action/rotate", {"X-Dashboard": "1", "Origin": f"http://127.0.0.1:{app.port}"})
    assert code == 200 and body["ok"] is True


def test_only_fixed_actions_and_fixed_arguments(http):
    call, fake, _ = http
    h = {"X-Dashboard": "1"}
    assert call("POST", "/api/action/rm%20-rf", h)[0] == 404
    assert call("POST", "/api/action/rotate;ls", h)[0] == 404
    assert call("POST", "/api/action/rotate?reason=evil", h)[0] == 404 or fake.calls[-1] == ("rotate", "--reason", "manual")
    call("POST", "/api/action/attack", h)
    assert fake.calls[-1] == ("simulate-attack", "honeytoken")
    call("POST", "/api/action/reset", h)
    assert fake.calls[-1] == ("reset",)
    assert call("GET", "/api/action/rotate")[0] == 404


def test_failed_command_reports_error(tmp_path):
    class Bad(FakeStack):
        def rotate_cmd(self, *a):
            return ["python3", "-c", "import sys; print('boom', file=sys.stderr); sys.exit(3)"]
    res = actions.run_action("rotate", Bad())
    assert res["ok"] is False and "exit 3" in res["error"] and "boom" in res["error"]


def test_failed_reset_and_missing_binary(tmp_path):
    class Bad(FakeStack):
        def reset(self):
            raise RuntimeError("web decoy did not start")

        def rotate_cmd(self, *a):
            return ["/nonexistent/mirage-rotate", *a]
    assert "reset failed" in actions.run_action("reset", Bad())["error"]
    assert "could not run" in actions.run_action("attack", Bad())["error"]


def test_busy_action_returns_409(http):
    call, _, app = http
    app.lock.acquire()
    try:
        assert call("POST", "/api/action/rotate", {"X-Dashboard": "1"})[0] == 409
    finally:
        app.lock.release()


# ---- end to end with the real project commands (sim backend) -----------------
def test_real_stack_every_button(tmp_path):
    stack = Stack(tmp_path / "run", free_port())
    try:
        stack.start()
        home = stack.home

        def st():
            return data.collect(home)
        assert st()["generation"] == 1 and set(st()["layers"]) == set(data.LAYERS)

        r = actions.run_action("visit", stack)
        assert r["ok"] and "HTTP 200" in r["output"]
        wait(lambda: any(a["layer"] == "software" and a["severity"] == "high" for a in st()["alerts"]))

        r = actions.run_action("rotate", stack)
        assert r["ok"] and st()["generation"] == 2
        assert st()["rotations"][0]["reason"] == "manual"

        before = st()["layers"]["data"]["lines"][0]
        r = actions.run_action("attack", stack)
        assert r["ok"] and "SIMULATED" in r["output"]
        wait(lambda: st()["generation"] == 3)
        assert any(a["severity"] == "critical" for a in st()["alerts"])
        assert st()["evidence_total"] == 1
        assert st()["layers"]["data"]["lines"][0] != before          # only the attacked layer changed

        for _ in range(3):
            assert actions.run_action("attack", stack)["ok"]
        wait(lambda: st()["merged"] == 3)
        assert st()["generation"] == 3                               # cooldown: no new rotation

        assert actions.run_action("reset", stack)["ok"]
        s = st()
        assert s["generation"] == 1 and s["alerts"] == [] and s["merged"] == 0 and s["evidence_total"] == 0
        assert actions.run_action("visit", stack)["ok"]               # web decoy serves the new route
        assert stack.healthy() == {"web_decoy": True, "collector": True}
    finally:
        stack.stop()
    assert not stack.healthy()["web_decoy"]


def test_reset_from_request_thread_keeps_processes_alive(tmp_path):
    """Regression: children spawned from a short-lived thread were killed when it ended."""
    import time
    stack = Stack(tmp_path / "run", free_port())
    try:
        stack.start()
        t = threading.Thread(target=stack.reset)
        t.start()
        t.join()
        time.sleep(1.5)
        assert stack.healthy() == {"web_decoy": True, "collector": True}
        assert actions.run_action("visit", stack)["ok"]
    finally:
        stack.stop()


def wait(test, seconds=15):
    import time
    end = time.time() + seconds
    while time.time() < end:
        if test():
            return
        time.sleep(0.2)
    raise AssertionError("condition not reached in time")


# ---- presentation sections: project data -----------------------------------------
def test_results_read_saved_files():
    r = project.results()
    assert r["tests"]["final"]["passed"] == 442 and r["tests"]["m2"]["passed"] == 384
    d = r["saved_demo"]
    assert d["merged"] == 9 and d["rotations"] == 5 and d["last_generation"] == 5


def test_results_missing_files_say_no_data(tmp_path):
    r = project.results(tmp_path)
    assert r["tests"]["final"]["passed"] is None and r["saved_demo"] is None


def test_status_columns_come_from_review_notes():
    s = project.status()
    assert s["found"] and all(s["columns"][k] for k in ("real", "simulated", "planned"))
    blob = json.dumps(s)
    assert "`" not in blob
    assert "Containment" in blob and "Linux backend" in blob and "Wazuh and multi-host" in blob
    assert any(i["area"] == "L3 software" for i in s["columns"]["real"])
    assert not any(i["area"] == "L3 software" for i in s["columns"]["simulated"])


def test_status_missing_file(tmp_path):
    assert project.status(tmp_path)["found"] is False


def test_phase1_is_separate_and_sourced():
    p = project.phase1()
    assert p["title"] == "Phase I results" and p["source"] and len(p["rows"]) == 9
    assert {r["id"] for r in p["rows"]} >= {"E7", "E8"}                      # the not-reproduced rows stay in


def test_architecture_sources_exist():
    src = project.sources()
    for key, files in src.items():
        for f in files:
            assert f["exists"], (key, f["path"])
    assert src["multihost"] == []                                              # planned: no code yet


def test_changes_show_old_and_new_without_secrets(tmp_path):
    write_home(tmp_path)
    rot = [{"action": "rotate", "ok": True, "generation": 3, "reason": "x", "layers": ["network", "data"], "ts": "t",
            "changes": {"network": {"old": {"banner": "OLD-B", "port": 1, "hostname": "h1", "credentials": [{"password": SECRETS[1]}]},
                                    "new": {"banner": "NEW-B", "port": 2, "hostname": "h2", "credentials": [{"password": SECRETS[1]}]}},
                        "data": {"old": {"path": "/a", "content": SECRETS[0]}, "new": {"path": "/b", "content": SECRETS[0]}}}}]
    (tmp_path / "logs" / "rotation.jsonl").write_text("\n".join(json.dumps(r) for r in rot) + "\n")
    s = data.collect(tmp_path)
    assert s["changes"]["data"] == {"old": "file /a", "new": "file /b"}
    assert "OLD-B" in s["changes"]["network"]["old"] and "NEW-B" in s["changes"]["network"]["new"]
    blob = json.dumps(s)
    assert not any(x in blob for x in SECRETS)


def test_static_files_and_no_path_traversal(http):
    call, _, _ = http
    for path in ("/style.css", "/app.js", "/index.html"):
        assert call("GET", path)[0] == 200
    assert call("GET", "/../pyproject.toml")[0] == 404
    assert call("GET", "/dashboard/stack.py")[0] == 404
    assert call("GET", "/%2e%2e/pyproject.toml")[0] == 404
    code, body = call("GET", "/api/static")
    assert code == 200 and body["results"]["tests"]["final"]["passed"] == 442 and "phase1" in body


def test_csp_allows_own_files_only(http):
    call, _, app = http
    req = urllib.request.Request(f"http://127.0.0.1:{app.port}/", headers={"Host": f"127.0.0.1:{app.port}"})
    csp = urllib.request.urlopen(req).headers["Content-Security-Policy"]
    assert "script-src 'self'" in csp and "style-src 'self'" in csp and "http" not in csp


# ---- presenter notes and full screen ------------------------------------------------
def _notes():
    js = (server.HERE / "app.js").read_text()
    block = js[js.index("const NOTES = {"):js.index("};", js.index("const NOTES = {"))]
    return dict(re.findall(r'(\w+): "([^"]+)"', block))


def test_notes_are_short_and_honest():
    n = _notes()
    assert list(n) == ["home", "problem", "architecture", "rotation", "live", "selection", "results", "status"]
    for k, v in n.items():
        assert len(re.findall(r"[.!?](?:\s|$)", v)) <= 2, k              # 1 or 2 sentences
    low = {k: v.lower() for k, v in n.items()}
    assert "simulated" in low["architecture"] and "simulated" in low["live"] and "simulated" in low["status"]
    assert "planned" in low["status"] and "not connected" in low["selection"]
    risky = ("containment", "wazuh", "multi-host", "cowrie", "auditd", "accounts", "selector")
    for k, v in low.items():                      # planned/simulated work is never called real
        for sentence in re.split(r"(?<=[.!?])\s+", v):
            if re.search(r"\breal\b", sentence) and any(w in sentence for w in risky):
                assert any(w in sentence for w in ("simulated", "planned", "not ")), (k, sentence)
    assert "442" in n["results"] and "not reproduced" in low["results"]


def test_fullscreen_button_and_keys_wired():
    html = (server.HERE / "index.html").read_text()
    js = (server.HERE / "app.js").read_text()
    css = (server.HERE / "style.css").read_text()
    assert 'id="fsbtn"' in html and "Full screen" in html
    assert 'k === "f"' in js and 'ev.code === "KeyF"' in js and "Press F11" in js
    assert "notes-open" in css and "padding-right:var(--notes-w)" in css and "top:var(--menu-h)" in css   # side panel, not an overlay
