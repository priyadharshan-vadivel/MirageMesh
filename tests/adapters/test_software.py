import json
from pathlib import Path

from mirage_mesh.decoys.fake_admin.app import create_app
from mirage_mesh.emitter import Emitter
from mirage_mesh.schema.event import DecoyAlertEvent


class Capture:
    def __init__(self) -> None:
        self.events: list[DecoyAlertEvent] = []

    def append(self, event: DecoyAlertEvent) -> None:
        self.events.append(event)


def test_get_gives_medium_view_event_and_form() -> None:
    cap = Capture()
    r = create_app(cap).test_client().get("/admin", environ_overrides={"REMOTE_ADDR": "192.0.2.5"})
    assert r.status_code == 200 and b"<form" in r.data
    (ev,) = cap.events
    assert (ev.event_action, ev.severity, ev.decoy_layer, ev.source_ip) == ("admin_page_view", "medium", "software", "192.0.2.5")
    assert ev.kill_chain_stage == "reconnaissance" and ev.mitre_techniques == ("T1595",)


def test_post_gives_high_attempt_and_401() -> None:
    cap = Capture()
    r = create_app(cap).test_client().post("/admin", data={"username": "root", "password": "pw"})
    assert r.status_code == 401 and b"Invalid credentials" in r.data
    (ev,) = cap.events
    assert (ev.event_action, ev.severity, ev.username) == ("login_attempt", "high", "root")
    assert ev.kill_chain_stage == "exploitation" and ev.mitre_techniques == ("T1110",)


def test_other_paths_and_methods_give_no_event() -> None:
    cap = Capture()
    c = create_app(cap).test_client()
    assert c.get("/other").status_code == 404
    assert c.get("/").status_code == 404
    assert c.put("/admin").status_code == 405
    assert cap.events == []


def test_oversize_body_still_recorded_without_username() -> None:
    cap = Capture()
    r = create_app(cap).test_client().post("/admin", data={"username": "u" * 10000, "password": "p"})
    assert r.status_code == 401 and [e.event_action for e in cap.events] == ["login_attempt"]
    assert cap.events[0].username is None


def test_username_sanitised_and_truncated() -> None:
    cap = Capture()
    create_app(cap).test_client().post("/admin", data={"username": "a\nb" + "x" * 200})
    name = cap.events[0].username
    assert name is not None and "\n" not in name and len(name) == 64


def test_real_emitter_writes_valid_line(tmp_path: Path) -> None:
    create_app(Emitter(tmp_path)).test_client().get("/admin")
    line = (tmp_path / "software-fakeadmin-01.jsonl").read_text().strip()
    assert DecoyAlertEvent.from_envelope(json.loads(line)).event_action == "admin_page_view"
