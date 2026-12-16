"""M2: the real Flask decoy (RouteTable, catch-all, alerts, rate limit, secrets)."""
import json
import time

import pytest

from mirage2.pipeline import Pipeline
from mirage2.sinks import read_jsonl
from mirage2.web import FileRouteTable, RouteTable, create_app, render_login, serve

WEB = {"rate_limit_per_minute": 30, "brute_force_failures": 5,
       "brute_force_window_seconds": 60, "scan_404_threshold": 20}
ACTIVE = {"/portal": {"decoy_id": "software-g0002", "template": "corporate_sso", "title": "Staff Portal Sign In"}}
RETIRED = {"/admin": {"decoy_id": "software-g0001", "template": "devops_console", "title": "x"}}


@pytest.fixture
def env(tmp_path):
    pipe = Pipeline(tmp_path / "logs")
    nonce_path = tmp_path / "nonces.json"
    table = RouteTable(ACTIVE, RETIRED)
    app = create_app(table, pipe, host="node1", web_cfg=dict(WEB), nonce_path=nonce_path)
    client = app.test_client()
    def get(path, ip="198.51.100.7", **kw):
        return client.get(path, environ_base={"REMOTE_ADDR": ip}, **kw)
    def post(path, data, ip="198.51.100.7", **kw):
        return client.post(path, data=data, environ_base={"REMOTE_ADDR": ip}, **kw)
    return pipe, table, get, post, nonce_path, tmp_path


def events(pipe):
    return read_jsonl(pipe.events_path)


def test_routetable_swap_keeps_old_routes_as_retired():
    t = RouteTable({"/a": {"decoy_id": "software-g0001"}})
    t.swap({"/b": {"decoy_id": "software-g0002"}})
    active, retired = t.snapshot()
    assert set(active) == {"/b"} and set(retired) == {"/a"}
    t.swap({"/a": {"decoy_id": "software-g0003"}})          # reusing a retired route
    active, retired = t.snapshot()
    assert set(active) == {"/a"} and set(retired) == {"/b"}


def test_file_route_table_reloads_when_engine_rewrites_file(tmp_path):
    p = tmp_path / "routes.json"
    p.write_text(json.dumps({"active": ACTIVE, "retired": {}}))
    t = FileRouteTable(p)
    assert set(t.snapshot()[0]) == {"/portal"}
    time.sleep(0.01)
    p.write_text(json.dumps({"active": {"/console": ACTIVE["/portal"]}, "retired": ACTIVE}))
    active, retired = t.snapshot()
    assert set(active) == {"/console"} and set(retired) == {"/portal"}
    p.write_text("{broken")                                    # keeps last good table
    assert set(t.snapshot()[0]) == {"/console"}


def test_active_route_200_and_alert(env):
    pipe, _, get, *_ = env
    r = get("/portal")
    assert r.status_code == 200 and b"Staff Portal Sign In" in r.data
    (ev,) = events(pipe)
    assert ev["event_type"] == "admin_scan" and ev["decoy_id"] == "software-g0002"
    assert ev["source_ip"] == "198.51.100.7" and ev["details"]["retired"] is False


def test_trailing_slash_is_same_route(env):
    pipe, _, get, *_ = env
    assert get("/portal/").status_code == 200


def test_retired_route_404_but_still_alerts(env):
    pipe, _, get, *_ = env
    r = get("/admin")
    assert r.status_code == 404
    (ev,) = events(pipe)
    assert ev["decoy_id"] == "software-g0001" and ev["details"]["retired"] is True
    assert ev["severity"] == "high"


def test_unknown_route_plain_404_no_alert(env):
    pipe, _, get, *_ = env
    assert get("/index.php").status_code == 404
    assert events(pipe) == []


def test_many_unknown_paths_is_scanning(env):
    pipe, _, get, *_ = env
    for i in range(20):
        get(f"/x{i}")
    (ev,) = events(pipe)
    assert ev["details"]["reason"] == "path_scanning"


def test_login_post_records_username_and_password_length_only(env):
    pipe, _, _, post, _, tmp = env
    secret = "Tr0ub4dor&3-unique-9971"
    r = post("/portal", {"username": "alice", "password": secret})
    assert r.status_code == 200 and b"Invalid" in r.data
    (ev,) = events(pipe)
    assert ev["event_type"] == "auth_failed" and ev["username"] == "alice"
    assert ev["details"]["password_length"] == len(secret)
    for f in tmp.rglob("*"):
        if f.is_file():
            assert secret not in f.read_text(errors="ignore"), f


def test_brute_force_after_5_failures(env):
    pipe, _, _, post, *_ = env
    for i in range(5):
        post("/portal", {"username": "root", "password": f"p{i}"})
    types = [e["event_type"] for e in events(pipe)]
    assert types.count("auth_failed") == 5 and types.count("brute_force") == 1
    bf = [e for e in events(pipe) if e["event_type"] == "brute_force"][0]
    assert bf["severity"] == "high" and bf["technique_id"] == "T1110"


def test_rate_limit_still_logs(env):
    pipe, _, get, *_ = env
    codes = [get("/portal").status_code for _ in range(35)]
    assert codes[:30] == [200] * 30 and set(codes[30:]) == {429}
    evs = events(pipe)
    assert len(evs) == 35
    assert sum(1 for e in evs if e["details"].get("rate_limited")) == 5


def test_x_forwarded_for_is_ignored(env):
    pipe, _, get, *_ = env
    get("/portal", headers={"X-Forwarded-For": "1.2.3.4"})
    assert events(pipe)[0]["source_ip"] == "198.51.100.7"


def test_forged_selftest_header_is_a_normal_alert(env):
    pipe, _, get, _, nonce_path, _ = env
    get("/portal", ip="127.0.0.1", headers={"X-Mirage-Selftest": "guess"})
    assert len(events(pipe)) == 1 and read_jsonl(pipe.selftest_path) == []


def test_valid_selftest_only_from_loopback(env):
    pipe, _, get, _, nonce_path, _ = env
    nonce_path.write_text(json.dumps({"n1": time.time() + 60}))
    get("/portal", ip="203.0.113.50", headers={"X-Mirage-Selftest": "n1"})
    assert len(events(pipe)) == 1                       # remote: counted as attack
    get("/portal", ip="127.0.0.1", headers={"X-Mirage-Selftest": "n1"})
    assert len(events(pipe)) == 1
    (st,) = read_jsonl(pipe.selftest_path)
    assert st["details"]["self_test"] is True


def test_expired_selftest_nonce_rejected(env):
    pipe, _, get, _, nonce_path, _ = env
    nonce_path.write_text(json.dumps({"n1": time.time() - 1}))
    get("/portal", ip="127.0.0.1", headers={"X-Mirage-Selftest": "n1"})
    assert len(events(pipe)) == 1


def test_three_distinct_login_templates():
    pages = {render_login({"template": t, "title": "T"}) for t in
             ("corporate_sso", "network_appliance", "devops_console")}
    assert len(pages) == 3


def test_server_header_does_not_reveal_flask(env):
    _, _, get, *_ = env
    assert get("/portal").headers["Server"] == "nginx"


def test_serve_refuses_non_loopback_bind(tmp_path):
    with pytest.raises(ValueError):
        serve(RouteTable(), Pipeline(tmp_path), host="h", web_cfg=WEB, nonce_path=None, bind="0.0.0.0", port=0)
