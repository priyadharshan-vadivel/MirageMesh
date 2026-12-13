"""Static checks of the lab deployment files (nothing here starts a VM or touches the host)."""

import re
import shutil
import subprocess
import xml.etree.ElementTree as ET
from pathlib import Path

import pytest

ROOT = Path(__file__).parents[2]
SH = sorted((ROOT / "deploy").rglob("*.sh")) + [ROOT / "deploy/lab/ar/mirage_mesh_handler"]
TEXT = [p for p in (ROOT / "deploy").rglob("*") if p.is_file()] + [ROOT / "Vagrantfile"]


def test_all_deploy_files_use_lf() -> None:
    assert [p.name for p in TEXT if b"\r" in p.read_bytes()] == []


@pytest.mark.skipif(shutil.which("bash") is None, reason="bash not available")
@pytest.mark.parametrize("script", SH, ids=lambda p: p.name)
def test_shell_syntax(script: Path) -> None:
    r = subprocess.run(["bash", "-n", script.name], capture_output=True, text=True, cwd=script.parent)
    assert r.returncode == 0, r.stderr


@pytest.mark.parametrize("name", ["manager-ossec-additions.xml", "agent-localfile.xml"])
def test_wazuh_fragments_are_wellformed(name: str) -> None:
    ET.fromstring("<r>" + (ROOT / "deploy/lab/wazuh" / name).read_text(encoding="utf-8") + "</r>")


def test_vagrantfile_pins_and_isolation() -> None:
    v = (ROOT / "Vagrantfile").read_text(encoding="utf-8")
    assert re.search(r'WAZUH_VERSION\s*=\s*ENV\.fetch\("MM_WAZUH_VERSION", "4\.14\.\d+"\)', v)
    assert 'synced_folder ".", "/vagrant", disabled: true' in v
    assert 'SUBNET == "192.168.10"' in v and 'ENV.fetch("MM_SUBNET", "192.168.60")' in v
    assert set(re.findall(r'vb\.name = "([^"]+)"', v)) == {"mirage-wazuh", "mirage-decoy"}  # never "linux"
    assert 'run: "never"' in v and "harden" in v
    assert "8192" in v and "cpus" in v


def test_decoy_account_never_gets_sudo() -> None:
    for p in TEXT:
        t = p.read_text(encoding="utf-8")
        assert not re.search(r"usermod\s+-aG\s+sudo\s+backup-admin|backup-admin\s+ALL=", t), p
    assert "alice ALL=(ALL) NOPASSWD:ALL" in (ROOT / "deploy/lab/provision-decoy.sh").read_text(encoding="utf-8")


def test_hardening_moves_ssh_off_22_and_disables_socket() -> None:
    h = (ROOT / "deploy/lab/harden-decoy.sh").read_text(encoding="utf-8")
    assert "Port 2200" in h and "ListenAddress ${DECOY_IP}" in h and "disable --now ssh.socket" in h
    assert "systemd-run --on-active" in h


def test_handler_wrapper_hardcodes_venv_and_never_evals() -> None:
    w = (ROOT / "deploy/lab/ar/mirage_mesh_handler").read_text(encoding="utf-8")
    assert "/opt/mirage-mesh/venv/bin/python" in w and "eval" not in w and "ar-capture" in w


def test_lab_config_uses_file_notifier_only() -> None:
    from mirage_mesh.config import load_settings

    s = load_settings(ROOT / "deploy/lab/mirage_mesh.lab.toml")
    assert s.notify_backends == ("file",) and s.account == "backup-admin"


def test_honeytoken_values_are_fake_in_every_deploy_file() -> None:
    for p in TEXT:
        t = p.read_text(encoding="utf-8")
        assert not re.search(r"AKIA(?!IOSFODNN7EXAMPLE)[A-Z0-9]{16}", t), p
