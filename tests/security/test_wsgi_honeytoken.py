import importlib
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).parents[2]


def test_wsgi_builds_app_from_config(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    cfg = tmp_path / "c.toml"
    cfg.write_text((ROOT / "config/mirage_mesh.example.toml").read_text(encoding="utf-8").replace(
        "/var/log/mirage-mesh", (tmp_path / "l").as_posix()), encoding="utf-8")
    monkeypatch.setenv("MIRAGE_MESH_CONFIG", str(cfg))
    sys.modules.pop("mirage_mesh.decoys.fake_admin.wsgi", None)
    mod = importlib.import_module("mirage_mesh.decoys.fake_admin.wsgi")
    r = mod.app.test_client().get("/admin")
    assert r.status_code == 200
    assert (tmp_path / "l" / "software-fakeadmin-01.jsonl").exists()


def test_honeytoken_is_obviously_fake(tmp_path: Path) -> None:
    out = tmp_path / "creds"
    subprocess.run([sys.executable, "-I", str(ROOT / "deploy/honeytoken/generate.py"), str(out)], check=True)
    text = out.read_text(encoding="utf-8")
    assert "EXAMPLE" in text and "FAKE" in text and "AKIAIOSFODNN7EXAMPLE" in text
