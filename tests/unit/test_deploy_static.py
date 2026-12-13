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


def test_hardening_allowusers_and_auth_methods() -> None:
    h = (ROOT / "deploy/lab/harden-decoy.sh").read_text(encoding="utf-8")
    assert "AllowUsers backup-admin alice" in h and "ListenAddress ${DECOY_IP}" in h
    alice = h.split("Match User alice")[1].split("Match User backup-admin")[0]
    assert "AuthenticationMethods publickey" in alice and "PasswordAuthentication no" in alice
    ba = h.split("Match User backup-admin")[1]
    assert "AuthenticationMethods password" in ba and "PubkeyAuthentication no" in ba
    assert "rm -rf /home/backup-admin/.ssh" in h


def test_verify_script_checks_every_hardening_item() -> None:
    v = (ROOT / "deploy/lab/verify-decoy.sh").read_text(encoding="utf-8")
    for needle in ("sshd Port is 2200", "ListenAddress is one host-only IP", "no wildcard listener on 2200",
                   "AllowUsers is exactly backup-admin + alice", "alice is key-only", "backup-admin is password-only",
                   "backup-admin has no ssh keys", "may not run sudo", "absent from sudoers files"):
        assert needle in v, needle


def test_collect_script_redacts_and_never_copies_key_files() -> None:
    t = (ROOT / "scripts/lab_collect.ps1").read_text(encoding="utf-8")
    assert "function Redact" in t and "PRIVATE KEY" in t and "Mirage-Lab-Not-A-Secret-1" in t
    assert "Copy-Item" not in t and "scp" not in t  # content is fetched as text and redacted, never copied as files


def test_delivery_gap_is_documented_and_kb_unchanged() -> None:
    assert (ROOT / "docs/proposals/delivery_upload.md").read_text(encoding="utf-8").count("EXTENSION") >= 3
    assert "6/7" in (ROOT / "docs/reproduction.md").read_text(encoding="utf-8")
    assert "file_upload" not in (ROOT / "src/mirage_mesh/kb/knowledge_base.toml").read_text(encoding="utf-8")


def test_verify_has_strict_sudo_checks_and_docs_forbid_provision_after_harden() -> None:
    v = (ROOT / "deploy/lab/verify-decoy.sh").read_text(encoding="utf-8")
    assert "sudo|admin|wheel" in v and "not allowed to run sudo" in v
    t = (ROOT / "docs/lab_setup.md").read_text(encoding="utf-8")
    assert "NEVER run `vagrant provision`" in t and "restore the `provisioned` snapshot" in t


def test_collect_writes_captured_samples_redacted() -> None:
    t = (ROOT / "scripts/lab_collect.ps1").read_text(encoding="utf-8")
    for src in ("authlog", "auditd", "cowrie"):
        assert f"SaveCaptured '{src}'" in t
