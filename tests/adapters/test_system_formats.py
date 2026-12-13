"""System adapter vs Ubuntu 24.04 log forms. Fixtures are hand-written from OpenSSH/sudo source strings
(docs/known_differences.md lists what still needs a live capture)."""

from pathlib import Path

import pytest

from mirage_mesh.adapters.base import normalize
from mirage_mesh.adapters.system_authlog import AuthLogAdapter

S = Path(__file__).parents[2] / "corpora" / "samples" / "authlog" / "synthetic"


def run(name: str) -> list[tuple[str, str | None]]:
    out = []
    for ln in (S / name).read_text(encoding="utf-8").splitlines():
        ev = normalize(AuthLogAdapter(), ln)
        out.append((ln, ev.event_action if ev else None))
    return out


def test_pam_uid_suffix_matches_only_the_exact_account() -> None:
    got = [a for _, a in run("pam_uid_suffix.log")]
    assert got == ["session_opened", None, None, None]  # backup-admin2(uid=), backup-administrator(uid=), closed


@pytest.mark.parametrize("name", ["formats_classic.log", "formats_rfc3339_offset.log"])
def test_both_timestamp_styles_give_identical_events(name: str) -> None:
    assert [a for _, a in run(name)] == ["auth_failure", "session_opened", "sudo_invocation", None]


def test_timestamp_styles_equivalent_fields() -> None:
    a = [normalize(AuthLogAdapter(), ln) for ln in (S / "formats_classic.log").read_text(encoding="utf-8").splitlines()]
    b = [normalize(AuthLogAdapter(), ln) for ln in (S / "formats_rfc3339_offset.log").read_text(encoding="utf-8").splitlines()]
    for x, y in zip(a, b, strict=True):
        assert (x is None) == (y is None)
        if x and y:
            assert (x.event_action, x.username, x.source_ip, x.severity) == (y.event_action, y.username, y.source_ip, y.severity)


def test_one_event_per_sudo_attempt_never_two() -> None:
    got = run("sudo_denial.log")
    # the pam_unix(sudo:auth) failure and the root session line yield nothing; the COMMAND= line yields exactly one
    assert [a for _, a in got] == [None, "sudo_invocation", "sudo_invocation", None, None]
    assert sum(a is not None for ln, a in got if "NOT in sudoers" in ln or "pam_unix(sudo" in ln) == 1


def test_denied_and_nonexistent_lookalikes_never_produce_events() -> None:
    got = run("sshd_denied_users.log")
    by_user = {ln: a for ln, a in got}
    for ln, a in by_user.items():
        if "backup-adm " in ln or "backup-admin2" in ln or "backup-administrator" in ln:
            assert a is None, ln
    # lines that merely mention the real account but are not an auth failure/session/sudo line: no event
    assert [a for ln, a in got if "Invalid user backup-admin from" in ln or "Connection closed" in ln
            or "pam_unix(sshd:auth)" in ln or "not listed" in ln] == [None] * 7
    # the genuine failed password for the decoy account is exactly one event
    assert [a for ln, a in got if "Failed password for backup-admin from" in ln] == ["auth_failure"]
