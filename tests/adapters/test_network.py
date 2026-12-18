import json
from pathlib import Path

import pytest

from mirage_mesh.adapters.base import normalize
from mirage_mesh.adapters.network_cowrie import CowrieAdapter
from mirage_mesh.schema.errors import SchemaValidationError

SAMPLES = Path(__file__).parents[2] / "corpora" / "samples" / "cowrie" / "reference"

EXPECTED = {
    "session_connect.json": ("ssh_connect", "medium"),
    "login_failed.json": ("ssh_login_failed", "high"),
    "login_success.json": ("ssh_login_success", "critical"),
    "command_input.json": ("ssh_command", "critical"),
    "file_download.json": ("ssh_file_download", "critical"),
}


def line(name: str) -> str:
    return (SAMPLES / name).read_text(encoding="utf-8").strip()


@pytest.mark.parametrize(("name", "exp"), EXPECTED.items())
def test_each_action_fixture(name: str, exp: tuple[str, str]) -> None:
    ev = normalize(CowrieAdapter(), line(name))
    assert ev is not None
    assert (ev.event_action, ev.severity, ev.decoy_layer, ev.decoy_type) == (*exp, "network", "fake_ssh")


def test_listing1_line_gives_listing1_event() -> None:
    ev = normalize(CowrieAdapter(), line("login_failed.json"))
    assert ev is not None
    env = ev.to_envelope()
    assert env["schema_version"] == "1.0"  # Listing 1: sibling of mirage_mesh
    got = env["mirage_mesh"]
    got.pop("timestamp")
    assert got == {
        "decoy_id": "network-ssh-cowrie-01", "decoy_layer": "network", "decoy_type": "fake_ssh",
        "event_action": "ssh_login_failed", "severity": "high", "kill_chain_stage": "credential_access",
        "mitre_techniques": ["T1110"], "source_ip": "198.51.100.23", "source_port": 51202,
        "username": "root", "details": {"session": "a1", "username": "root"},
    }


def test_password_never_copied() -> None:
    ev = normalize(CowrieAdapter(), line("login_failed.json"))
    assert ev is not None and "hunter2" not in json.dumps(ev.to_envelope())


def test_command_and_download_context() -> None:
    cmd = normalize(CowrieAdapter(), line("command_input.json"))
    dl = normalize(CowrieAdapter(), line("file_download.json"))
    assert cmd is not None and cmd.details["input"] == "uname -a"
    assert dl is not None and dl.details["url"] == "http://203.0.113.50/x.sh"


@pytest.mark.parametrize("name", ["unknown_eventid.json", "command_failed.json", "malformed.json", "not_an_object.json"])
def test_discarded(name: str) -> None:
    assert normalize(CowrieAdapter(), line(name)) is None


@pytest.mark.parametrize("raw", [None, 5, b"\xff\xfe", "", "x" * 100000])
def test_garbage_never_raises(raw: object) -> None:
    assert normalize(CowrieAdapter(), raw) is None


def test_invalid_port_is_a_validation_error() -> None:
    with pytest.raises(SchemaValidationError):
        normalize(CowrieAdapter(), line("bad_port.json"))
