"""M2: rotation against a REAL Flask server on 127.0.0.1, including the monitoring-gap test."""
import random
import threading
import urllib.error
import urllib.request

import pytest

from mirage2.config import load_config
from mirage2.rotation.engine import build_engine
from mirage2.sinks import read_jsonl
from mirage2.web import FileRouteTable, serve


def http(url, ua="test"):
    req = urllib.request.Request(url, headers={"User-Agent": ua})
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status
    except urllib.error.HTTPError as e:
        return e.code


@pytest.fixture
def live(tmp_path):
    home = tmp_path / "home"
    web = {"port": 0, "rate_limit_per_minute": 100000, "verify_timeout_seconds": 5}
    cfg = load_config(None, overrides={"home": str(home), "host": "node1",
                                       "rotation": {"retire_grace_seconds": 0}, "web": web})
    eng0 = build_engine(cfg, rng=random.Random(9))
    srv = serve(FileRouteTable(home / "run" / "web_routes.json"), eng0.pipeline, host="node1",
                web_cfg=cfg["web"], nonce_path=home / "run" / "selftest_nonces.json", port=0)
    port = srv.server_port
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    cfg.data["web"]["verify_url"] = f"http://127.0.0.1:{port}"
    eng = build_engine(cfg, rng=random.Random(9))
    yield eng, f"http://127.0.0.1:{port}"
    srv.shutdown()


def route(eng):
    return eng.store.load()["layers"]["software"]["active"]["route"]


def test_verify_uses_the_running_server(live):
    eng, base = live
    res = eng.init(role="edge_web")
    assert res.ok, res.error
    assert res.details["verify"]["software"]["method"] == "http"


def test_old_route_404_with_alert_new_route_200(live):
    eng, base = live
    eng.init(role="edge_web")
    old = route(eng)
    assert http(base + old) == 200
    assert eng.rotate(reason="manual").ok
    new = route(eng)
    assert new != old
    n_before = len(read_jsonl(eng.pipeline.events_path))
    assert http(base + old, ua="old-probe") == 404
    assert http(base + new, ua="new-probe") == 200
    evs = read_jsonl(eng.pipeline.events_path)[n_before:]
    by_ua = {e["details"]["user_agent"]: e for e in evs}
    assert by_ua["old-probe"]["details"]["retired"] is True
    assert by_ua["old-probe"]["decoy_id"] == "software-g0001"
    assert by_ua["new-probe"]["decoy_id"] == "software-g0002"


def test_no_monitoring_gap_during_rotations(live):
    """Continuous requests while rotating: every request to an active or retired decoy alerts."""
    eng, base = live
    eng.init(role="edge_web")
    routes_file = eng.cfg.home / "run" / "web_routes.json"
    stop = threading.Event()
    sent = []

    def hammer():
        import json
        n = 0
        while not stop.is_set():
            data = json.loads(routes_file.read_text())
            for r in list(data["active"]) + list(data["retired"]):
                ua = f"gap-{n}"
                code = http(base + r, ua=ua)
                sent.append((ua, r, code))
                n += 1

    workers = [threading.Thread(target=hammer) for _ in range(3)]
    for w in workers:
        w.start()
    for _ in range(4):
        assert eng.rotate(layers=["software"], reason="gap-test").ok
    stop.set()
    for w in workers:
        w.join()

    assert len(sent) > 50
    assert {c for _, _, c in sent} <= {200, 404}
    alerted = {e["details"]["user_agent"] for e in read_jsonl(eng.pipeline.events_path)}
    missing = [s for s in sent if s[0] not in alerted]
    assert missing == [], f"{len(missing)} requests produced no alert, e.g. {missing[:3]}"
