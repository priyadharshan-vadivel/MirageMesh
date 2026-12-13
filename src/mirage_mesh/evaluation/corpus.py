"""Seeded generators for the attack and benign corpora (T12; paper Sec. VII-A rebuilt from its description).

Observations are generated in *native-trigger space*: for each design action the native trigger comes
from the knowledge base, a native-format observation is synthesised, and the expected outcome is
read from the KB. The adapters must then re-derive the same outcome from the raw observation alone.
All addresses come from the RFC 5737 documentation ranges.
"""

from __future__ import annotations

import json
import random
import tomllib
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from mirage_mesh.kb.loader import KnowledgeBase, default_kb
from mirage_mesh.schema.vocab import TYPE_TO_LAYER

ROOT = Path(__file__).resolve().parents[3]
DESIGN = ROOT / "corpora" / "design.toml"
RFC5737 = ("192.0.2", "198.51.100", "203.0.113")
BASE = datetime(2026, 11, 4, 9, 0, 0, tzinfo=UTC)
ACCOUNT = "backup-admin"
# Paper totals the design must satisfy (Sec. VII-A / Table V).
PAPER_LAYERS = {"network": 65, "system": 65, "software": 27, "data": 14}
PAPER_SEVERITY = {"medium": 26, "high": 66, "critical": 79}
SESSION_LAYERS: dict[str, tuple[int, ...]] = {  # which of the 12 sessions touch which layer
    "network": (1, 2, 3, 4, 5, 12), "system": (6, 7, 8, 12), "software": (9, 10, 12), "data": (11, 12),
}
LOOKALIKES = ("backup-administrator", "admin-backup", "xbackup-admin", "backup-admin-2", "dev-backup-admin",
              "Backup-Admin", "backup_admin", "backup-adm")
USERS = ("alice", "bob", "carol", "dave", "ops", "deploy", "svc-monitor")
LOGIN_NAMES = ("root", "admin", "ubuntu", "pi", "test", "oracle", "git")
COMMANDS = ("uname -a", "id", "cat /etc/passwd", "ls -la /root", "whoami", "ps aux", "ifconfig")
SUDO_CMDS = ("/usr/bin/cat /etc/shadow", "/bin/ls /root", "/usr/bin/id", "/usr/bin/su -")
ADMIN_CMDS = ("/usr/bin/apt update", "/bin/systemctl restart nginx", "/usr/bin/journalctl -xe")
PROCS = (("cat", "/usr/bin/cat"), ("less", "/usr/bin/less"), ("python3", "/usr/bin/python3"), ("cp", "/usr/bin/cp"))
OTHER_KEYS = ("config_changes", "identity", "time_change", "mount", "sshd_config")
HTTP_PATHS = ("/", "/login", "/robots.txt", "/administrator", "/admin/", "/static/site.css", "/wp-login.php",
              "/api/health", "/favicon.ico", "/index.html")


@dataclass
class Ctx:
    rng: random.Random
    when: datetime
    ip: str
    port: int
    sid: str
    serial: int


Builder = Callable[[Ctx], tuple[str, Any]]  # -> (input_type, raw)


def _iso(c: Ctx, tz: str = "Z") -> str:
    return c.when.strftime("%Y-%m-%dT%H:%M:%S.%f") + ("Z" if tz == "Z" else "+00:00")


def _cowrie(native: str, c: Ctx, **extra: Any) -> tuple[str, Any]:
    d = {"eventid": native, "src_ip": c.ip, "src_port": c.port, "session": c.sid, "sensor": "decoy",
         "timestamp": _iso(c)}
    d.update(extra)
    return "line", json.dumps(d, sort_keys=True)


def _login(native: str, c: Ctx) -> tuple[str, Any]:
    u, p = c.rng.choice(LOGIN_NAMES), c.rng.choice(("123456", "password", "toor", "hunter2"))
    return _cowrie(native, c, username=u, password=p, message=f"login attempt [{u}/{p}]")


def _auth(c: Ctx, proc: str, msg: str) -> str:
    return f"{_iso(c, '+')} decoyhost {proc}[{c.rng.randint(1000, 9999)}]: {msg}"


def _failed(c: Ctx, user: str) -> str:
    inv = c.rng.choice(("", "invalid user "))
    return _auth(c, "sshd", f"Failed password for {inv}{user} from {c.ip} port {c.port} ssh2")


def _session(c: Ctx, user: str) -> str:
    return _auth(c, "sshd", f"pam_unix(sshd:session): session opened for user {user}(uid=1001) by (uid=0)")


def _sudo(c: Ctx, user: str, cmd: str) -> str:
    return _auth(c, "sudo", f"    {user} : TTY=pts/0 ; PWD=/home/{user} ; USER=root ; COMMAND={cmd}")


def _audit(c: Ctx, key: str, path: str) -> list[str]:
    p, (comm, exe) = f"msg=audit({c.when.timestamp():.3f}:{c.serial}):", c.rng.choice(PROCS)
    a, u, e = 1000, c.rng.choice((0, 1001, 33)), c.rng.choice((0, 1001, 1002))
    return [
        f'type=SYSCALL {p} arch=c000003e syscall=257 success=yes exit=3 ppid=2100 pid={c.rng.randint(3000, 9000)} '
        f'auid={a} uid={u} gid={u} euid={e} suid={u} fsuid={u} tty=pts0 ses=3 comm="{comm}" exe="{exe}" key="{key}"',
        f'type=CWD {p} cwd="/home/alice"',
        f'type=PATH {p} item=0 name="{path}" inode=131 dev=08:01 mode=0100600 ouid=0 ogid=0 nametype=NORMAL',
        f"type=PROCTITLE {p} proctitle=636174",
    ]


def _http(method: str, path: str, c: Ctx, form: dict[str, str] | None = None) -> tuple[str, Any]:
    return "http", {"method": method, "path": path, "form": form or {}, "remote_addr": c.ip, "remote_port": c.port}


def attack_builders(account: str, watch_key: str, token: str) -> dict[str, Builder]:
    """Native-trigger -> builder (the trigger keys are the KB's ``native`` values)."""

    def download(c: Ctx) -> tuple[str, Any]:
        url = f"http://203.0.113.{c.rng.randint(1, 254)}/x{c.rng.randint(1, 9)}.sh"
        return _cowrie("cowrie.session.file_download", c, url=url)

    def post_login(c: Ctx) -> tuple[str, Any]:
        form = {"username": c.rng.choice(LOGIN_NAMES), "password": f"Pw-{c.rng.randint(100, 999)}"}
        return _http("POST", "/admin", c, form)

    return {
        "cowrie.session.connect": lambda c: _cowrie("cowrie.session.connect", c, message="New connection"),
        "cowrie.login.failed": lambda c: _login("cowrie.login.failed", c),
        "cowrie.login.success": lambda c: _login("cowrie.login.success", c),
        "cowrie.command.input": lambda c: _cowrie("cowrie.command.input", c, input=c.rng.choice(COMMANDS)),
        "cowrie.session.file_download": download,
        "sshd.failed_password": lambda c: ("line", _failed(c, account)),
        "pam.session_open": lambda c: ("line", _session(c, account)),
        "sudo.command": lambda c: ("line", _sudo(c, account, c.rng.choice(SUDO_CMDS))),
        "GET /admin": lambda c: _http("GET", "/admin", c),
        "POST /admin": post_login,
        "auditd.watch_hit": lambda c: ("audit", _audit(c, watch_key, token)),
    }


def _key_login(c: Ctx) -> tuple[str, Any]:
    if c.serial % 2:
        user = c.rng.choice(USERS)
        return "line", _auth(c, "sshd", f"Accepted publickey for {user} from {c.ip} port {c.port} ssh2: RSA SHA256:abc")
    return "line", _session(c, c.rng.choice(USERS))


def _sudo_admin(c: Ctx) -> tuple[str, Any]:
    user = c.rng.choice(USERS)
    if c.serial % 2:
        return "line", _sudo(c, user, c.rng.choice(ADMIN_CMDS))
    return "line", _auth(c, "sudo", f"pam_unix(sudo:session): session opened for user root(uid=0) by {user}(uid=1000)")


def _cron(c: Ctx) -> tuple[str, Any]:
    state = "opened for user root(uid=0) by (uid=0)" if c.serial % 2 else "closed for user root"
    return "line", _auth(c, "CRON", f"pam_unix(cron:session): session {state}")


def _lookalike(c: Ctx) -> tuple[str, Any]:
    name = c.rng.choice(LOOKALIKES)
    if c.serial % 3 == 0:
        return "line", _failed(c, name)
    if c.serial % 3 == 1:
        return "line", _session(c, name)
    return "line", _sudo(c, name, c.rng.choice(SUDO_CMDS))


def _audit_other(c: Ctx) -> tuple[str, Any]:
    return "audit", _audit(c, c.rng.choice(OTHER_KEYS), "/etc/ssh/sshd_config")


def _http_other(c: Ctx) -> tuple[str, Any]:
    return _http(c.rng.choice(("GET", "POST")), c.rng.choice(HTTP_PATHS), c, {"username": "x", "password": "y"})


def benign_builders() -> dict[str, tuple[str, str, Builder]]:
    """category -> (layer, input_type, builder). Benign audit records never carry the honeytoken key."""
    return {
        "key_login": ("system", "line", _key_login),
        "sudo_admin": ("system", "line", _sudo_admin),
        "failed_other": ("system", "line", lambda c: ("line", _failed(c, c.rng.choice(USERS + LOGIN_NAMES)))),
        "cron": ("system", "line", _cron),
        "audit_other_key": ("data", "audit", _audit_other),
        "http_other": ("software", "http", _http_other),
        "lookalike": ("system", "line", _lookalike),
    }


def load_design(path: Path = DESIGN) -> dict[str, Any]:
    return tomllib.loads(path.read_text(encoding="utf-8"))


def check_design(counts: dict[str, int], kb: KnowledgeBase) -> None:
    """Fail loudly if the KB changed under the design, or the design misses the paper's totals."""
    rows = {a: (t, e) for t, a, e in kb.items()}
    if set(counts) != set(rows) or min(counts.values()) < 1:
        raise ValueError(f"design actions {sorted(counts)} != knowledge base actions {sorted(rows)}")
    layers: dict[str, int] = {}
    sev: dict[str, int] = {}
    for a, n in counts.items():
        t, e = rows[a]
        layers[TYPE_TO_LAYER[t]] = layers.get(TYPE_TO_LAYER[t], 0) + n
        sev[e.severity] = sev.get(e.severity, 0) + n
    if layers != PAPER_LAYERS or sev != PAPER_SEVERITY:
        raise ValueError(f"design layers {layers} / severities {sev} != paper {PAPER_LAYERS} / {PAPER_SEVERITY}")


def _ctx(rng: random.Random, session: int, seq: int, serial: int, ips: dict[int, str]) -> Ctx:
    ips.setdefault(session, f"{rng.choice(RFC5737)}.{rng.randint(1, 254)}")
    return Ctx(rng, BASE + timedelta(hours=session, seconds=seq * 7, milliseconds=rng.randint(0, 999)), ips[session],
               rng.randint(1024, 65535), f"s{session:02d}{rng.randint(0, 0xFFFF):04x}", serial)


def generate_attack(design: dict[str, Any] | None = None, kb: KnowledgeBase | None = None) -> list[dict[str, Any]]:
    design, kb = design or load_design(), kb or default_kb()
    counts: dict[str, int] = design["attack"]["counts"]
    check_design(counts, kb)
    rng, ips = random.Random(design["seed"]), dict[int, str]()
    builders = attack_builders(ACCOUNT, "mirage_honeytoken", "/opt/backup/.aws/credentials")
    order = {(t, a): i for i, (t, a, _) in enumerate(kb.items())}
    plan: list[tuple[int, int, str, str]] = []  # (session, order, dtype, action)
    cursor = dict.fromkeys(SESSION_LAYERS, 0)
    for (dtype, action), idx in sorted(order.items(), key=lambda kv: kv[1]):
        layer = TYPE_TO_LAYER[dtype]
        for _ in range(counts[action]):
            sess = SESSION_LAYERS[layer][cursor[layer] % len(SESSION_LAYERS[layer])]
            cursor[layer] += 1
            plan.append((sess, idx, dtype, action))
    plan.sort(key=lambda p: (p[0], p[1]))
    out: list[dict[str, Any]] = []
    seq_in_session: dict[int, int] = {}
    for n, (sess, _, dtype, action) in enumerate(plan, start=1):
        seq_in_session[sess] = seq_in_session.get(sess, 0) + 1
        entry = kb.lookup(dtype, action)
        assert entry is not None
        itype, raw = builders[entry.native](_ctx(rng, sess, seq_in_session[sess], 4000 + n, ips))
        out.append({
            "id": f"A-{n:04d}", "session": f"S{sess:02d}", "seq": seq_in_session[sess], "layer": TYPE_TO_LAYER[dtype],
            "input_type": itype, "raw": raw,
            "expected": {"event": True, "decoy_type": dtype, "action": action, "severity": entry.severity,
                         "stage": entry.stage, "techniques": list(entry.techniques)},
        })
    return out


def generate_benign(design: dict[str, Any] | None = None) -> list[dict[str, Any]]:
    design = design or load_design()
    rng, ips = random.Random(design["seed"] + 1), dict[int, str]()
    builders = benign_builders()
    out: list[dict[str, Any]] = []
    n = 0
    for cat, count in design["benign"]["counts"].items():
        layer, _, build = builders[cat]
        for i in range(count):
            n += 1
            itype, raw = build(_ctx(rng, 1 + i % 12, i, i, ips))
            out.append({"id": f"B-{n:04d}", "category": cat, "layer": layer, "input_type": itype, "raw": raw,
                        "expected": {"event": False}})
    return out


def write_jsonl(path: Path, rows: list[dict[str, Any]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        for r in rows:
            fh.write(json.dumps(r, sort_keys=True) + "\n")


def read_jsonl(path: Path) -> list[dict[str, Any]]:
    return [json.loads(x) for x in path.read_text(encoding="utf-8").splitlines() if x]


def generate_all(out_dir: Path = ROOT / "corpora") -> None:
    write_jsonl(out_dir / "attack" / "attack.jsonl", generate_attack())
    write_jsonl(out_dir / "benign" / "benign.jsonl", generate_benign())
