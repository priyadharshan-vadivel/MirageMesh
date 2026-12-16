"""M1: log parsers for L1 (Cowrie), L2 (auth.log), L4 (auditd) and the line follower."""
import json
import os

import pytest

from mirage2 import schema
from mirage2.monitors import LineFollower
from mirage2.rotation import data, network, system

POOL = ("admin-service", "deploy-key", "sys-check")
OWNERS = {"sys-check": "system-g0002"}


# ---------- L2: whole-word matching on auth.log ----------
@pytest.mark.parametrize("line,user,etype", [
    ("Dec 15 10:00:01 node1 sshd[811]: Failed password for invalid user sys-check from 203.0.113.9 port 50122 ssh2",
     "sys-check", "auth_failed"),
    ("Dec 15 10:00:01 node1 sshd[811]: Failed password for admin-service from 203.0.113.9 port 50122 ssh2",
     "admin-service", "auth_failed"),
    ("Dec 15 10:00:02 node1 sshd[812]: Accepted publickey for deploy-key from 203.0.113.9 port 50123 ssh2",
     "deploy-key", "decoy_login"),
    ("Dec 15 10:00:03 node1 su[900]: FAILED SU (to root) sys-check on pts/1",
     "sys-check", "privilege_attempt"),
    ("Dec 15 10:00:04 node1 sudo:  deploy-key : user NOT in sudoers ; TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/bin/sh",
     "deploy-key", "privilege_attempt"),
])
def test_auth_lines_for_pool_accounts_alert(line, user, etype):
    ev = system.parse_auth_line(line, POOL, OWNERS, "system-g0002", "node1")
    assert ev is not None
    assert schema.validate_event(ev) == []
    assert ev["username"] == user and ev["event_type"] == etype
    assert ev["decoy_id"] == "system-g0002"


def test_inactive_pool_account_still_alerts():
    line = "Dec 15 10:00:01 node1 sshd[811]: Failed password for invalid user admin-service from 203.0.113.9 port 1 ssh2"
    ev = system.parse_auth_line(line, POOL, OWNERS, "system-g0002", "node1")
    assert ev is not None and ev["details"]["account_active"] is False


@pytest.mark.parametrize("name", ["sys-check2", "my-admin-service", "deploy-keys", "xsys-check", "sys-check.bak"])
def test_look_alike_names_do_not_alert(name):
    for tmpl in (
        "Dec 15 10:00:01 node1 sshd[811]: Failed password for invalid user {} from 203.0.113.9 port 1 ssh2",
        "Dec 15 10:00:02 node1 sshd[812]: Accepted publickey for {} from 203.0.113.9 port 2 ssh2",
        "Dec 15 10:00:03 node1 su[900]: FAILED SU (to root) {} on pts/1",
    ):
        assert system.parse_auth_line(tmpl.format(name), POOL, OWNERS, "system-g0002", "node1") is None


def test_whole_word_helper():
    assert system.whole_word("sys-check", "user sys-check from")
    assert not system.whole_word("sys-check", "user sys-check2 from")
    assert not system.whole_word("admin-service", "user my-admin-service from")


def test_unrelated_auth_line_ignored():
    line = "Dec 15 10:00:01 node1 sshd[811]: Accepted publickey for alice from 10.0.0.5 port 1 ssh2"
    assert system.parse_auth_line(line, POOL, OWNERS, "system-g0002", "node1") is None


# ---------- L1: Cowrie JSON log ----------
@pytest.mark.parametrize("rec,etype", [
    ({"eventid": "cowrie.session.connect", "src_ip": "203.0.113.5", "session": "a1"}, "probe"),
    ({"eventid": "cowrie.login.failed", "src_ip": "203.0.113.5", "username": "root", "password": "123456", "session": "a1"}, "auth_failed"),
    ({"eventid": "cowrie.login.success", "src_ip": "203.0.113.5", "username": "root", "password": "toor", "session": "a1"}, "decoy_login"),
    ({"eventid": "cowrie.command.input", "src_ip": "203.0.113.5", "input": "uname -a", "session": "a1"}, "shell_command"),
    ({"eventid": "cowrie.session.file_download", "src_ip": "203.0.113.5", "url": "http://x/y.sh", "session": "a1"}, "file_download"),
])
def test_cowrie_records_map_to_events(rec, etype):
    rec = {"timestamp": "2026-12-15T10:00:00.123456Z", **rec}
    ev = network.parse_cowrie_record(rec, "network-g0003", "node1")
    assert schema.validate_event(ev) == []
    assert ev["event_type"] == etype and ev["decoy_id"] == "network-g0003"
    assert ev["source_ip"] == "203.0.113.5"
    if "password" in rec:
        assert "password" not in json.dumps(ev).replace("password_length", "")
        assert ev["details"]["password_length"] == len(rec["password"])


def test_cowrie_unknown_eventid_ignored():
    assert network.parse_cowrie_record({"eventid": "cowrie.client.size"}, "network-g0001", "n") is None


def test_cowrie_env_and_userdb_rendering():
    from mirage2 import profiles
    import random
    p = profiles.generate("network", 4, rng=random.Random(2))
    env = network.render_cowrie_env(p)
    assert env["COWRIE_HONEYPOT_HOSTNAME"] == p["hostname"]
    assert env["COWRIE_SSH_VERSION"] == p["banner"]
    assert env["COWRIE_SHELL_KERNEL_VERSION"] == p["kernel"]
    assert all(k.startswith("COWRIE_") for k in env)
    userdb = network.render_userdb(p)
    for c in p["credentials"]:
        assert f"{c['username']}:x:{c['password']}" in userdb.splitlines()


# ---------- L4: auditd records ----------
def _audit_lines(key, pid, path="/srv/deploy/.aws/credentials", serial=77):
    return [
        f'type=SYSCALL msg=audit(1765792800.123:{serial}): arch=c000003e syscall=257 success=yes exit=3 '
        f'ppid=1 pid={pid} auid=1000 uid=0 gid=0 comm="cat" exe="/usr/bin/cat" key="{key}"',
        f'type=PATH msg=audit(1765792800.123:{serial}): item=0 name="{path}" inode=5 nametype=NORMAL',
    ]


def test_audit_record_becomes_honeytoken_event():
    evs = data.audit_lines_to_events(_audit_lines("mirage_g0008", 4242), "node1", selftests=[])
    (ev,) = evs
    assert schema.validate_event(ev) == []
    assert ev["event_type"] == "honeytoken_access" and ev["decoy_id"] == "data-g0008"
    assert ev["details"]["path"] == "/srv/deploy/.aws/credentials"
    assert ev["details"]["pid"] == 4242 and ev["details"]["comm"] == "cat"


def test_audit_ignores_other_keys():
    assert data.audit_lines_to_events(_audit_lines("ssh_config", 1), "node1", selftests=[]) == []


def test_audit_selftest_needs_pid_and_marker():
    lines = _audit_lines("mirage_g0008", 4242)
    st = [{"pid": 4242, "key": "mirage_g0008", "nonce": "n1"}]
    assert data.audit_lines_to_events(lines, "node1", selftests=st) == []
    # same key, other pid (e.g. a real root attacker): still an alert
    other = data.audit_lines_to_events(_audit_lines("mirage_g0008", 999), "node1", selftests=st)
    assert len(other) == 1
    # same pid but no self-test marker for this key: still an alert
    assert len(data.audit_lines_to_events(lines, "node1",
                                          selftests=[{"pid": 4242, "key": "mirage_g0007", "nonce": "x"}])) == 1


def test_audit_rule_lines():
    p = {"path": "/srv/deploy/.aws/credentials", "audit_key": "mirage_g0008"}
    assert data.audit_add_args(p) == ["-w", "/srv/deploy/.aws/credentials", "-p", "rwa", "-k", "mirage_g0008"]
    assert data.audit_remove_args(p) == ["-W", "/srv/deploy/.aws/credentials", "-p", "rwa", "-k", "mirage_g0008"]


# ---------- log follower: partial lines and rotation ----------
def test_follower_waits_for_complete_lines(tmp_path):
    log = tmp_path / "x.log"
    f = LineFollower(log, tmp_path / "x.offset")
    assert f.read_new() == []
    log.write_text("one\ntw")
    assert f.read_new() == ["one"]
    with log.open("a") as fh:
        fh.write("o\nthree\n")
    assert f.read_new() == ["two", "three"]
    assert f.read_new() == []


def test_follower_survives_restart(tmp_path):
    log = tmp_path / "x.log"
    log.write_text("a\nb\n")
    assert LineFollower(log, tmp_path / "o").read_new() == ["a", "b"]
    with log.open("a") as fh:
        fh.write("c\n")
    assert LineFollower(log, tmp_path / "o").read_new() == ["c"]


def test_follower_handles_rotation_and_truncation(tmp_path):
    log = tmp_path / "x.log"
    log.write_text("a\nb\n")
    f = LineFollower(log, tmp_path / "o")
    assert f.read_new() == ["a", "b"]
    os.rename(log, tmp_path / "x.log.1")      # logrotate: new file, new inode
    log.write_text("c\n")
    assert f.read_new() == ["c"]
    log.write_text("")                         # copytruncate
    with log.open("a") as fh:
        fh.write("d\n")
    assert f.read_new() == ["d"]
