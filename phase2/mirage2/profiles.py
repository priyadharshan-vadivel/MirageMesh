"""Generate a new decoy profile for one layer.

Every secret in a profile is generated here from a cryptographic RNG by default.
Nothing real is ever placed in a decoy (safety rule 3).
"""
from __future__ import annotations

import base64
import copy
import random
import string

from . import schema

_SYS_RNG = random.SystemRandom()

# --- L1 network: personas keep banner, OS and kernel consistent with each other
PERSONAS = (
    {"os": "Ubuntu 22.04.4 LTS", "banner": "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.10",
     "kernel": "5.15.0-105-generic", "build": "#115-Ubuntu SMP Mon Apr 15 09:52:04 UTC 2024",
     "arch": "x86_64"},
    {"os": "Ubuntu 24.04.1 LTS", "banner": "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5",
     "kernel": "6.8.0-45-generic", "build": "#45-Ubuntu SMP PREEMPT_DYNAMIC Fri Aug 30 12:02:04 UTC 2024",
     "arch": "x86_64"},
    {"os": "Debian GNU/Linux 12 (bookworm)", "banner": "SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u3",
     "kernel": "6.1.0-25-amd64", "build": "#1 SMP PREEMPT_DYNAMIC Debian 6.1.106-3 (2024-08-26)",
     "arch": "x86_64"},
    {"os": "Debian GNU/Linux 11 (bullseye)", "banner": "SSH-2.0-OpenSSH_8.4p1 Debian-5+deb11u3",
     "kernel": "5.10.0-32-amd64", "build": "#1 SMP Debian 5.10.223-1 (2024-08-10)",
     "arch": "x86_64"},
)
HOST_ROLES = ("web", "app", "db", "backup", "build", "jump", "files", "mon")
HOST_ENVS = ("prod", "stg", "int", "dc1", "core")
SSH_PORTS = (2222, 2223, 2200, 2022, 8022, 22022)
SSH_USERS = ("root", "admin", "ubuntu", "deploy", "backup", "oracle", "git", "test")

# --- L2 system
ACCOUNT_POOL = ("admin-service", "deploy-key", "sys-check")

# --- L3 software
WEB_ROUTES = ("/admin", "/portal", "/console", "/v1/management", "/manage/login", "/ops/dashboard")
WEB_TEMPLATES = ("corporate_sso", "network_appliance", "devops_console")
WEB_TITLES = {
    "corporate_sso": ("Employee Single Sign-On", "Staff Portal Sign In", "Intranet Login"),
    "network_appliance": ("Gateway Management", "Firewall Administration", "Switch Web Console"),
    "devops_console": ("Operations Console", "Build Server Login", "Deployment Manager"),
}

# --- L4 data
HONEYTOKEN_PATHS = (
    ("aws", "/opt/backup/.aws/credentials"),
    ("aws", "/srv/deploy/.aws/credentials"),
    ("aws", "/var/lib/jenkins/.aws/credentials"),
    ("ssh", "/srv/deploy/.ssh/id_backup"),
    ("ssh", "/home/svc-backup/.ssh/id_ed25519"),
    ("env", "/opt/app/shared/.env.production"),
)

MASK = "********"


def _rand(rng, alphabet, n):
    return "".join(rng.choice(alphabet) for _ in range(n))


def _password(rng):
    return _rand(rng, string.ascii_letters + string.digits + "!@#%^*-_", 14)


def _pick_different(rng, options, avoid):
    choices = [o for o in options if o not in avoid]
    return rng.choice(choices or list(options))


def _network(gen, prev, rng, avoid):
    # banner, OS and kernel change together (one persona); host name changes too
    persona = PERSONAS[_pick_different(rng, range(len(PERSONAS)), {prev["persona"]} if prev else set())]
    hostname = f"{rng.choice(HOST_ROLES)}-{rng.choice(HOST_ENVS)}-{rng.randint(1, 24):02d}"
    while prev and hostname == prev["hostname"]:
        hostname = f"{rng.choice(HOST_ROLES)}-{rng.choice(HOST_ENVS)}-{rng.randint(1, 24):02d}"
    used_ports = set(avoid.get("ports", ())) | ({prev["port"]} if prev else set())
    prev_pw = {c["password"] for c in prev["credentials"]} if prev else set()
    creds = []
    for user in rng.sample(SSH_USERS, 3):
        pw = _password(rng)
        while pw in prev_pw:
            pw = _password(rng)
        creds.append({"username": user, "password": pw})
    return {
        "persona": PERSONAS.index(persona),
        "os": persona["os"], "banner": persona["banner"], "kernel": persona["kernel"],
        "kernel_build": persona["build"], "arch": persona["arch"],
        "hostname": hostname,
        "port": _pick_different(rng, SSH_PORTS, used_ports),
        "credentials": creds,
    }


def _system(gen, prev, rng, avoid):
    prev_names = {a["name"] for a in prev["accounts"]} if prev else set()
    free = [n for n in ACCOUNT_POOL if n not in prev_names] or list(ACCOUNT_POOL)
    k = rng.randint(1, min(2, len(free)))
    names = sorted(rng.sample(free, k))
    return {
        "accounts": [{
            "name": n,
            "uid": rng.randint(1100, 1999),
            "home": f"/var/lib/{n}",
            "shell": "/usr/sbin/nologin",
            "password_locked": True,
            "sudo": False,
            "groups": [],
        } for n in names],
        "pool": list(ACCOUNT_POOL),
    }


def _software(gen, prev, rng, avoid):
    used = set(avoid.get("routes", ())) | ({prev["route"]} if prev else set())
    # a different login page as well as a different path
    template = _pick_different(rng, WEB_TEMPLATES, {prev["template"]} if prev else set())
    return {
        "route": _pick_different(rng, WEB_ROUTES, used),
        "template": template,
        "title": rng.choice(WEB_TITLES[template]),
    }


def _aws_content(rng):
    key_id = "AKIA" + _rand(rng, string.ascii_uppercase + "234567", 16)
    secret = _rand(rng, string.ascii_letters + string.digits + "/+", 40)
    return ("[default]\n"
            f"aws_access_key_id = {key_id}\n"
            f"aws_secret_access_key = {secret}\n"
            "region = ap-south-1\n")


def _ssh_content(rng):
    # random bytes in the OpenSSH armour: looks like a key, is not a usable key
    blob = base64.b64encode(bytes(rng.getrandbits(8) for _ in range(300))).decode()
    lines = [blob[i:i + 70] for i in range(0, len(blob), 70)]
    return "-----BEGIN OPENSSH PRIVATE KEY-----\n" + "\n".join(lines) + "\n-----END OPENSSH PRIVATE KEY-----\n"


def _env_content(rng):
    return (f"DB_HOST=db-{rng.choice(HOST_ENVS)}-{rng.randint(1, 9):02d}.internal\n"
            "DB_USER=app_rw\n"
            f"DB_PASSWORD={_password(rng)}\n"
            f"API_TOKEN={_rand(rng, string.ascii_lowercase + string.digits, 32)}\n")


def _data(gen, prev, rng, avoid):
    used = set(avoid.get("paths", ())) | ({prev["path"]} if prev else set())
    options = [p for p in HONEYTOKEN_PATHS if p[1] not in used] or list(HONEYTOKEN_PATHS)
    kind, path = rng.choice(options)
    content = {"aws": _aws_content, "ssh": _ssh_content, "env": _env_content}[kind](rng)
    return {"kind": kind, "path": path, "audit_key": f"mirage_g{gen:04d}", "content": content}


_GENERATORS = {"network": _network, "system": _system, "software": _software, "data": _data}


def generate(layer, generation, previous=None, rng=None, avoid=None) -> dict:
    """New profile for `layer`. `previous` is the active profile being replaced;
    `avoid` lists ports/routes/paths that are still in use and must not be reused."""
    if layer not in _GENERATORS:
        raise ValueError(f"unknown layer {layer!r}")
    rng = rng or _SYS_RNG
    body = _GENERATORS[layer](int(generation), previous, rng, avoid or {})
    return {
        "layer": layer,
        "generation": int(generation),
        "decoy_id": schema.decoy_id(layer, generation),
        "created_at": schema.utc_now(),
        **body,
    }


def redact(profile: dict) -> dict:
    """Copy of the profile safe to print or log: generated secrets are masked."""
    p = copy.deepcopy(profile)
    for c in p.get("credentials", []):
        c["password"] = MASK
    if "content" in p:
        p["content"] = MASK
    return p
