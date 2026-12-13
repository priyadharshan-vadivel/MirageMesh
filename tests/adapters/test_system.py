from pathlib import Path

import pytest

from mirage_mesh.adapters.base import normalize
from mirage_mesh.adapters.system_authlog import AuthLogAdapter

S = Path(__file__).parents[2] / "corpora" / "samples" / "authlog" / "synthetic"


def lines(name: str) -> list[str]:
    return (S / name).read_text(encoding="utf-8").splitlines()


def test_each_action_fixture() -> None:
    evs = [normalize(AuthLogAdapter(), ln) for ln in lines("decoy_account.log")]
    assert [e.event_action if e else None for e in evs] == [
        "auth_failure", "auth_failure", "session_opened", "sudo_invocation"]
    assert [e.severity for e in evs if e] == ["high", "high", "critical", "high"]
    assert all(e and e.decoy_layer == "system" and e.username == "backup-admin" for e in evs)
    first, _, _, sudo = evs
    assert first is not None and (first.source_ip, first.source_port) == ("198.51.100.23", 40022)
    assert sudo is not None and sudo.details["command"] == "/usr/bin/cat /etc/shadow"


def test_lookalikes_give_zero_events() -> None:
    assert [normalize(AuthLogAdapter(), ln) for ln in lines("lookalikes.log")] == [None] * 9


def test_other_benign_lines_give_zero_events() -> None:
    # real users, root sessions (incl. one *invoked by* the decoy account), cron, injection attempts,
    # unsupported message types, garbage
    assert [normalize(AuthLogAdapter(), ln) for ln in lines("benign_other.log")] == [None] * 11


def test_configurable_account() -> None:
    ln = "Nov  4 09:20:01 h sshd[1]: Failed password for deploy-bait from 192.0.2.1 port 22 ssh2"
    assert normalize(AuthLogAdapter(account="deploy-bait"), ln) is not None
    assert normalize(AuthLogAdapter(), ln) is None


def test_account_with_regex_metacharacters_is_literal() -> None:
    ln = "Nov  4 09:20:01 h sshd[1]: Failed password for backupXadmin from 192.0.2.1 port 22 ssh2"
    assert normalize(AuthLogAdapter(account="backup.admin"), ln) is None


@pytest.mark.parametrize("raw", [None, 3, b"\xff", "", "x" * 10000])
def test_garbage_never_raises(raw: object) -> None:
    assert normalize(AuthLogAdapter(), raw) is None
