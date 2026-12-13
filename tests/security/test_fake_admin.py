import logging
from pathlib import Path

import pytest

from mirage_mesh.decoys.fake_admin.app import create_app
from mirage_mesh.emitter import Emitter

PASSWORD = "S3cr3t-Passw0rd-MARKER"


def test_password_never_reaches_disk_logs_or_response(tmp_path: Path, caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level(logging.DEBUG)
    c = create_app(Emitter(tmp_path / "logs")).test_client()
    r = c.post("/admin", data={"username": "root", "password": PASSWORD}, headers={"X-Password": PASSWORD})
    assert PASSWORD.encode() not in r.data
    assert PASSWORD not in caplog.text
    for f in tmp_path.rglob("*"):
        if f.is_file():
            assert PASSWORD not in f.read_text(encoding="utf-8", errors="replace")


def test_password_field_is_never_read() -> None:
    # Strongest form: even accessing it would be a defect. The source must not mention it.
    src = (Path(__file__).parents[2] / "src/mirage_mesh/decoys/fake_admin/app.py").read_text(encoding="utf-8")
    code = "\n".join(ln for ln in src.splitlines() if not ln.lstrip().startswith(("#", '"""', "*")))
    assert 'form.get("password")' not in code and 'form["password"]' not in code and "request.values" not in code


def test_x_forwarded_for_ignored(tmp_path: Path) -> None:
    c = create_app(Emitter(tmp_path)).test_client()
    c.get("/admin", headers={"X-Forwarded-For": "1.2.3.4", "X-Real-IP": "5.6.7.8", "Forwarded": "for=9.9.9.9"},
          environ_overrides={"REMOTE_ADDR": "192.0.2.77"})
    text = (tmp_path / "software-fakeadmin-01.jsonl").read_text()
    assert "192.0.2.77" in text and "1.2.3.4" not in text and "5.6.7.8" not in text and "9.9.9.9" not in text


def test_response_does_not_reflect_input() -> None:
    c = create_app().test_client()
    r = c.post("/admin", data={"username": "<script>alert(1)</script>"})
    assert b"<script>alert" not in r.data


def test_recording_failure_does_not_break_page() -> None:
    class Boom:
        def append(self, event: object) -> None:
            raise OSError("disk full")

    assert create_app(Boom()).test_client().get("/admin").status_code == 200  # type: ignore[arg-type]
