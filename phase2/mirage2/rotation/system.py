"""L2 system: decoy accounts and auth.log detection with whole-word matching."""
from __future__ import annotations

import re

from .. import schema

# characters that may appear inside a Linux user name: a match must not touch them
_NAME_CHARS = r"A-Za-z0-9_.\-$"

_PATTERNS = (
    (re.compile(r"sshd\[\d+\]: Failed \S+ for (?:invalid user )?(?P<user>\S+) from (?P<ip>\S+)"), "auth_failed"),
    (re.compile(r"sshd\[\d+\]: Invalid user (?P<user>\S+) from (?P<ip>\S+)"), "auth_failed"),
    (re.compile(r"sshd\[\d+\]: Accepted \S+ for (?P<user>\S+) from (?P<ip>\S+)"), "decoy_login"),
    (re.compile(r"(?:login|systemd-logind)\[\d+\]: .*session opened for user (?P<user>\S+?)(?:\(|\s|$)"), "decoy_login"),
    (re.compile(r"su(?:\[\d+\])?: (?:FAILED SU|\(to \S+\)) .*?(?P<user>\S+) on "), "privilege_attempt"),
    (re.compile(r"sudo(?:\[\d+\])?:\s+(?P<user>\S+) : "), "privilege_attempt"),
)


def whole_word(name: str, text: str) -> bool:
    """True if `name` appears in `text` as a whole user name (sys-check != sys-check2)."""
    return re.search(rf"(?<![{_NAME_CHARS}]){re.escape(name)}(?![{_NAME_CHARS}])", text) is not None


def parse_auth_line(line: str, pool, owners: dict, default_decoy_id: str, host: str):
    """Return a DecoyAlertEvent if the line shows use of ANY pool account, active or not."""
    for rx, etype in _PATTERNS:
        m = rx.search(line)
        if not m:
            continue
        user = m.group("user")
        if user not in pool:                 # exact name, never a substring
            return None
        if not whole_word(user, line):       # defensive second check
            return None
        ip = m.groupdict().get("ip")
        if ip in (None, "", "UNKNOWN"):
            ip = None
        decoy = owners.get(user, default_decoy_id)
        # never infer "self-test" from log text: an attacker can influence it.
        # The collector skips self-tests by registered PID + marker instead.
        details = {"account_active": user in owners, "raw": line[:500]}
        return schema.make_event(layer="system", event_type=etype, host=host, decoy_id=decoy,
                                 source_ip=ip, username=user, details=details)
    return None


def passwd_line(acct: dict) -> str:
    return f"{acct['name']}:x:{acct['uid']}:{acct['uid']}:mirage decoy:{acct['home']}:{acct['shell']}"


def shadow_line(acct: dict) -> str:
    return f"{acct['name']}:!*:20000:0:99999:7:::"     # '!' = locked password


def useradd_args(acct: dict) -> list[str]:
    """Command the linux backend will run (M6). No sudo group, nologin shell, locked."""
    return ["useradd", "--system", "--no-create-home", "--home-dir", acct["home"],
            "--shell", acct["shell"], "--uid", str(acct["uid"]), acct["name"]]


def sample_event(profile: dict, host: str) -> dict:
    return schema.make_event(
        layer="system", event_type="auth_failed", host=host, decoy_id=profile["decoy_id"],
        source_ip="127.0.0.1", username=profile["accounts"][0]["name"], details={"sample": True})
