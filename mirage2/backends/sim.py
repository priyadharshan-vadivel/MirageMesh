"""sim backend: every layer works inside a sandbox folder, without root.

What is simulated (backend=sim):
  network  - no Docker: the Cowrie container is a folder with its rendered env,
             userdb.txt, the docker command it would run, and its JSON log.
  system   - no useradd: accounts go into sandbox passwd/shadow files; auth.log is a sandbox file.
  data     - no auditctl: watches live in a sandbox rules table, audit records are
             written by `access()` in real auditd format. Honeytoken files are real
             files, but inside sandbox/fs/.
  software - the Flask decoy is REAL; only its route file location is sandbox-managed.
"""
from __future__ import annotations

import json
import os
import shutil
import time
import urllib.error
import urllib.request
import uuid
from pathlib import Path

from .. import schema
from ..rotation import data as data_logic
from ..rotation import network as net_logic
from ..rotation import software as sw_logic
from ..rotation import system as sys_logic
from ..sinks import read_jsonl
from ..state import atomic_write_text
from .base import LayerBackend, RotationRefused


def _read_json(path, default):
    try:
        return json.loads(Path(path).read_text())
    except (FileNotFoundError, ValueError):
        return default


def _write_json(path, obj, mode=0o640):
    atomic_write_text(path, json.dumps(obj, indent=2, sort_keys=True) + "\n", mode)


class SimContext:
    def __init__(self, home: Path, host: str, pipeline, web_cfg: dict, network_cfg: dict):
        self.home = Path(home)
        self.sandbox = self.home / "sandbox"
        self.host = host
        self.pipeline = pipeline
        self.web_cfg = web_cfg
        self.network_cfg = network_cfg
        self.routes_path = self.home / "run" / "web_routes.json"
        self.nonce_path = self.home / "run" / "selftest_nonces.json"


class SimLayer(LayerBackend):
    name = "sim"

    def __init__(self, ctx: SimContext):
        self.ctx = ctx
        self.root = ctx.sandbox / self.layer
        self.decoys = self.root / "decoys"
        self.decoys.mkdir(parents=True, exist_ok=True)

    # -- bookkeeping ------------------------------------------------------
    def _dir(self, decoy_id):
        return self.decoys / decoy_id

    def manifest(self, decoy_id) -> dict | None:
        return _read_json(self._dir(decoy_id) / "manifest.json", None)

    def present(self) -> set:
        return {p.name for p in self.decoys.iterdir() if p.is_dir()}

    def current(self):
        return _read_json(self.root / "ACTIVE.json", {}).get("decoy_id")

    def _set_current(self, decoy_id):
        _write_json(self.root / "ACTIVE.json", {"decoy_id": decoy_id, "at": schema.utc_now()})

    def monitored(self) -> set:
        return set(_read_json(self.root / "MONITORED.json", []))

    def _monitor(self, decoy_id, on: bool):
        m = self.monitored()
        m.add(decoy_id) if on else m.discard(decoy_id)
        _write_json(self.root / "MONITORED.json", sorted(m))

    def _selftest(self, event) -> None:
        self.ctx.pipeline.process(event, selftest=True)

    # self-test markers: (pid + marker) of reads made by the rotation service itself
    def selftests(self) -> list:
        return _read_json(self.root / "selftests.json", [])

    def _register_selftest(self, entry: dict) -> None:
        marks = self.selftests() + [{**entry, "pid": os.getpid(), "at": schema.utc_now()}]
        _write_json(self.root / "selftests.json", marks[-50:], 0o600)

    def log_sources(self) -> dict:
        """name -> log file the collector must follow for this layer."""
        return {}

    # -- template methods ---------------------------------------------------
    def prepare(self, profile):
        d = self._dir(profile["decoy_id"])
        d.mkdir(parents=True, exist_ok=True)
        _write_json(d / "manifest.json", profile, 0o600)   # first, so a crash can be cleaned up
        self._monitor(profile["decoy_id"], True)            # monitoring before the decoy
        self._prepare(profile)

    def switch(self, new, old):
        self._switch(new, old)

    def retire(self, decoy_id):
        profile = self.manifest(decoy_id)
        if profile is not None:
            self._remove(profile, retired=True)
        self._monitor(decoy_id, False)
        shutil.rmtree(self._dir(decoy_id), ignore_errors=True)

    def rollback(self, new, old):
        if self.current() == new["decoy_id"]:
            self._unswitch(new, old)
        self._remove(new, retired=False)
        self._monitor(new["decoy_id"], False)
        shutil.rmtree(self._dir(new["decoy_id"]), ignore_errors=True)

    # -- per-layer hooks ----------------------------------------------------
    def _prepare(self, profile): ...
    def _remove(self, profile, retired: bool): ...

    def _switch(self, new, old):
        self._set_current(new["decoy_id"])

    def _unswitch(self, new, old):
        self._set_current(old["decoy_id"] if old else None)


# ============================================================== L1 network
class SimNetwork(SimLayer):
    layer = "network"

    def _log_path(self, decoy_id):
        return self._dir(decoy_id) / "var" / "log" / "cowrie" / "cowrie.json"

    def _prepare(self, p):
        d = self._dir(p["decoy_id"])
        env = net_logic.render_cowrie_env(p)
        atomic_write_text(d / "cowrie.env", "".join(f"{k}={v}\n" for k, v in env.items()))
        atomic_write_text(d / "etc" / "userdb.txt", net_logic.render_userdb(p), 0o600)
        _write_json(d / "docker_run.json", {
            "simulated": True,
            "argv": net_logic.docker_run_args(p, self.ctx.network_cfg.get("cowrie_image", "cowrie/cowrie"),
                                              str(d / "etc" / "userdb.txt"))})
        self._log_path(p["decoy_id"]).parent.mkdir(parents=True, exist_ok=True)
        self._log_path(p["decoy_id"]).touch()

    def verify(self, p):
        d = self._dir(p["decoy_id"])
        env = dict(line.split("=", 1) for line in (d / "cowrie.env").read_text().splitlines() if line)
        if env.get("COWRIE_SSH_VERSION") != p["banner"]:
            return False, {"reason": "banner does not answer as expected"}
        for other in self.present() - {p["decoy_id"]}:
            m = self.manifest(other)
            if m and m["port"] == p["port"]:
                return False, {"reason": f"port {p['port']} already used by {other}"}
        session = f"selftest-{uuid.uuid4().hex[:12]}"
        self._register_selftest({"session": session})
        rec = {"eventid": "cowrie.session.connect", "src_ip": "127.0.0.1", "src_port": 0,
               "dst_port": 2222, "session": session, "sensor": p["hostname"],
               "timestamp": schema.utc_now(), "self_test": True}
        with self._log_path(p["decoy_id"]).open("a") as fh:
            fh.write(json.dumps(rec) + "\n")
        for line in self._log_path(p["decoy_id"]).read_text().splitlines():
            r = json.loads(line)
            if r.get("session") == session:
                ev = net_logic.parse_cowrie_record(r, p["decoy_id"], self.ctx.host)
                ev["details"]["self_test"] = True
                self._selftest(ev)
                return True, {"method": "sim cowrie log", "session": session}
        return False, {"reason": "self-test record not seen in cowrie log"}

    def redirect(self):
        return _read_json(self.root / "redirect.json", None)

    def current(self):
        r = self.redirect()
        return r["target"] if r else None

    def _switch(self, new, old):
        # the redirect from the public SSH port to container B is ONE file replace
        _write_json(self.root / "redirect.json", {"target": new["decoy_id"], "port": new["port"]})

    def _unswitch(self, new, old):
        if old:
            self._switch(old, None)
        else:
            (self.root / "redirect.json").unlink(missing_ok=True)

    def cowrie_log(self, decoy_id) -> Path:
        return self._log_path(decoy_id)

    def log_sources(self) -> dict:
        return {f"cowrie-{d}": self._log_path(d) for d in sorted(self.present())}

    def is_selftest_record(self, rec: dict) -> bool:
        return bool(rec.get("self_test")) and any(
            m.get("session") == rec.get("session") for m in self.selftests())


# ============================================================== L2 system
class SimSystem(SimLayer):
    layer = "system"

    @property
    def passwd(self):
        return self.root / "etc" / "passwd"

    @property
    def shadow(self):
        return self.root / "etc" / "shadow"

    @property
    def auth_log(self):
        return self.root / "auth.log"

    def accounts(self) -> dict:
        out = {}
        shadow = {}
        if self.shadow.exists():
            for line in self.shadow.read_text().splitlines():
                f = line.split(":")
                shadow[f[0]] = f[1]
        if self.passwd.exists():
            for line in self.passwd.read_text().splitlines():
                f = line.split(":")
                out[f[0]] = {"uid": int(f[2]), "home": f[5], "shell": f[6],
                             "locked": shadow.get(f[0], "").startswith("!")}
        return out

    def _write_accounts(self, accts: dict):
        self.passwd.parent.mkdir(parents=True, exist_ok=True)
        atomic_write_text(self.passwd, "".join(sys_logic.passwd_line({"name": n, **a}) + "\n"
                                               for n, a in sorted(accts.items())), 0o644)
        atomic_write_text(self.shadow, "".join(sys_logic.shadow_line({"name": n}) + "\n"
                                               for n in sorted(accts)), 0o600)

    def _owned_elsewhere(self, decoy_id) -> set:
        names = set()
        for other in self.present() - {decoy_id}:
            m = self.manifest(other)
            if m:
                names |= {a["name"] for a in m["accounts"]}
        return names

    def _prepare(self, p):
        accts = self.accounts()
        for a in p["accounts"]:
            accts[a["name"]] = {"uid": a["uid"], "home": a["home"], "shell": a["shell"]}
        self._write_accounts(accts)
        _write_json(self._dir(p["decoy_id"]) / "useradd.json",
                    {"simulated": True, "argv": [sys_logic.useradd_args(a) for a in p["accounts"]]})

    def _remove(self, p, retired):
        keep = self._owned_elsewhere(p["decoy_id"])
        accts = {n: a for n, a in self.accounts().items()
                 if n in keep or n not in {x["name"] for x in p["accounts"]}}
        self._write_accounts(accts)

    def log_sources(self) -> dict:
        return {"auth": self.auth_log}

    def is_selftest_line(self, line: str) -> bool:
        return any(f"sshd[{m['pid']}]" in line and f"mirage-selftest={m['nonce']}" in line
                   for m in self.selftests())

    def owners(self) -> dict:
        cur = self.current()
        m = self.manifest(cur) if cur else None
        return {a["name"]: cur for a in m["accounts"]} if m else {}

    def verify(self, p):
        accts = self.accounts()
        for a in p["accounts"]:
            got = accts.get(a["name"])
            if not got or not got["locked"] or got["shell"] != "/usr/sbin/nologin":
                return False, {"reason": f"account {a['name']} missing or not locked/nologin"}
        nonce = uuid.uuid4().hex[:12]
        self._register_selftest({"nonce": nonce})
        name = p["accounts"][0]["name"]
        line = (f"{time.strftime('%b %d %H:%M:%S')} {self.ctx.host} sshd[{os.getpid()}]: "
                f"Failed password for invalid user {name} from 127.0.0.1 port 0 ssh2 mirage-selftest={nonce}")
        with self.auth_log.open("a") as fh:
            fh.write(line + "\n")
        owners = {a["name"]: p["decoy_id"] for a in p["accounts"]}
        for l in self.auth_log.read_text().splitlines():
            if nonce in l:
                ev = sys_logic.parse_auth_line(l, tuple(p["pool"]), owners, p["decoy_id"], self.ctx.host)
                if ev:
                    ev["details"]["self_test"] = True
                    self._selftest(ev)
                    return True, {"method": "sim auth.log", "account": name}
        return False, {"reason": "self-test auth.log line was not detected"}


# ============================================================== L3 software
class SimSoftware(SimLayer):
    layer = "software"

    def routes(self) -> dict:
        return _read_json(self.ctx.routes_path, {"active": {}, "retired": {}, "primary": None})

    def _write_routes(self, r):
        r["updated_at"] = schema.utc_now()
        _write_json(self.ctx.routes_path, r, 0o644)

    def current(self):
        return self.routes().get("primary")

    def _prepare(self, p):
        r = self.routes()
        r["active"][p["route"]] = sw_logic.route_meta(p)   # new route served beside the old one
        r["retired"].pop(p["route"], None)
        self._write_routes(r)

    def _switch(self, new, old):
        r = self.routes()
        for route, meta in list(r["active"].items()):
            if route != new["route"]:
                r["retired"][route] = meta                 # old route keeps alerting (404 + alert)
        r["active"] = {new["route"]: sw_logic.route_meta(new)}
        r["primary"] = new["decoy_id"]
        self._write_routes(r)                              # one atomic file replace

    def _unswitch(self, new, old):
        r = self.routes()
        r["active"] = {old["route"]: sw_logic.route_meta(old)} if old else {}
        if old:
            r["retired"].pop(old["route"], None)
        r["primary"] = old["decoy_id"] if old else None
        self._write_routes(r)

    def _remove(self, p, retired):
        if retired:
            return                       # retired routes stay as alert-only tripwires
        r = self.routes()
        if r["active"].get(p["route"], {}).get("decoy_id") == p["decoy_id"]:
            del r["active"][p["route"]]
        if r["retired"].get(p["route"], {}).get("decoy_id") == p["decoy_id"]:
            del r["retired"][p["route"]]
        self._write_routes(r)

    def monitored(self) -> set:
        # the Flask app emits an event for every active or retired route
        r = self.routes()
        served = {m["decoy_id"] for m in list(r["active"].values()) + list(r["retired"].values())}
        return super().monitored() | served

    def _add_nonce(self, nonce):
        t = {k: v for k, v in _read_json(self.ctx.nonce_path, {}).items() if v > time.time()}
        t[nonce] = time.time() + 60
        _write_json(self.ctx.nonce_path, t, 0o600)

    def _drop_nonce(self, nonce):
        t = _read_json(self.ctx.nonce_path, {})
        t.pop(nonce, None)
        _write_json(self.ctx.nonce_path, t, 0o600)

    def _seen(self, nonce, timeout):
        deadline = time.monotonic() + timeout
        while True:
            for ev in reversed(read_jsonl(self.ctx.pipeline.selftest_path)[-200:]):
                if ev.get("details", {}).get("selftest_nonce") == nonce:
                    return ev
            if time.monotonic() >= deadline:
                return None
            time.sleep(0.05)

    def verify(self, p):
        nonce = uuid.uuid4().hex
        self._add_nonce(nonce)
        try:
            method, status = None, None
            url = self.ctx.web_cfg.get("verify_url")
            if url:
                req = urllib.request.Request(url.rstrip("/") + p["route"],
                                             headers={"X-Mirage-Selftest": nonce})
                try:
                    with urllib.request.urlopen(req, timeout=self.ctx.web_cfg.get("verify_timeout_seconds", 3)) as resp:
                        status, method = resp.status, "http"
                except urllib.error.HTTPError as exc:
                    status, method = exc.code, "http"
                except (urllib.error.URLError, OSError):
                    method = None            # server not running: fall back to in-process
            if method is None:
                from ..web import FileRouteTable, create_app
                app = create_app(FileRouteTable(self.ctx.routes_path), self.ctx.pipeline,
                                 host=self.ctx.host, web_cfg=self.ctx.web_cfg, nonce_path=self.ctx.nonce_path)
                resp = app.test_client().get(p["route"], headers={"X-Mirage-Selftest": nonce},
                                             environ_base={"REMOTE_ADDR": "127.0.0.1"})
                status, method = resp.status_code, "in-process (web server not running)"
            if status != 200:
                return False, {"reason": f"new route answered {status}", "method": method}
            ev = self._seen(nonce, self.ctx.web_cfg.get("verify_timeout_seconds", 3))
            if ev is None or ev["decoy_id"] != p["decoy_id"]:
                return False, {"reason": "self-test alert did not arrive", "method": method}
            return True, {"method": method, "status": status}
        finally:
            self._drop_nonce(nonce)


# ============================================================== L4 data
class SimData(SimLayer):
    layer = "data"

    @property
    def audit_dir(self):
        return self.ctx.sandbox / "audit"

    def file_for(self, logical_path: str) -> Path:
        """Where a honeytoken with this absolute path lives inside the sandbox."""
        rel = Path(logical_path).relative_to("/")
        return self.ctx.sandbox / "fs" / rel

    # -- simulated auditctl ---------------------------------------------------
    def audit_status(self) -> dict:
        return _read_json(self.audit_dir / "status.json", {"enabled": 1})

    def set_audit_enabled(self, value: int):
        _write_json(self.audit_dir / "status.json", {"enabled": int(value)})

    def _rules(self) -> list:
        return _read_json(self.audit_dir / "rules.json", [])

    def watch_keys(self) -> set:
        return {r["key"] for r in self._rules()}

    def persisted_rules_text(self) -> str:
        p = self.audit_dir / "rules.d" / "mirage.rules"
        return p.read_text() if p.exists() else ""

    def _auditctl(self, args):
        """Apply `auditctl -w/-W ...` to the sandbox rules table and persist rules.d."""
        if self.audit_status().get("enabled") == 2:
            raise RotationRefused("audit rules are locked (enabled 2) until reboot")
        flag, path, key = args[0], args[1], args[5]
        rules = [r for r in self._rules() if not (r["path"] == path and r["key"] == key)]
        if flag == "-w":
            rules.append({"path": path, "perms": args[3], "key": key})
        _write_json(self.audit_dir / "rules.json", rules)
        with open(self.audit_dir / "auditctl.log", "a") as fh:
            fh.write(f"{schema.utc_now()} backend=sim auditctl {' '.join(args)}\n")
        atomic_write_text(self.audit_dir / "rules.d" / "mirage.rules",
                          data_logic.rules_file_text([{"path": r["path"], "audit_key": r["key"]} for r in rules]),
                          0o640)

    @property
    def audit_log(self) -> Path:
        return self.audit_dir / "audit.log"

    def access(self, logical_path: str, *, pid: int, comm: str = "cat", uid: int = 1000) -> str:
        """Read a sandbox file the way a process would; write audit records if watched."""
        content = self.file_for(logical_path).read_text()
        for r in self._rules():
            if r["path"] == logical_path:
                serial = int(time.time() * 1000) % 10_000_000
                t = f"{time.time():.3f}"
                self.audit_log.parent.mkdir(parents=True, exist_ok=True)
                with self.audit_log.open("a") as fh:
                    fh.write(f'type=SYSCALL msg=audit({t}:{serial}): arch=c000003e syscall=257 success=yes '
                             f'exit=3 ppid=1 pid={pid} auid={uid} uid={uid} gid={uid} comm="{comm}" '
                             f'exe="/usr/bin/{comm}" key="{r["key"]}"\n')
                    fh.write(f'type=PATH msg=audit({t}:{serial}): item=0 name="{logical_path}" '
                             f'nametype=NORMAL\n')
        return content

    def selftests(self) -> list:
        return _read_json(self.audit_dir / "selftests.json", [])

    def log_sources(self) -> dict:
        return {"audit": self.audit_log}

    # -- layer hooks ---------------------------------------------------------
    def preflight(self):
        if self.audit_status().get("enabled") == 2:
            raise RotationRefused("audit rules are locked (auditctl -s shows enabled 2); refusing to rotate")

    def monitored(self) -> set:
        out = set()
        for k in self.watch_keys():
            m = data_logic.KEY_RE.match(k)
            if m:
                out.add(schema.decoy_id("data", int(m.group(1))))
        return out

    def _monitor(self, decoy_id, on):
        pass   # monitoring for this layer IS the audit watch

    def _prepare(self, p):
        f = self.file_for(p["path"])
        f.parent.mkdir(parents=True, exist_ok=True)              # 1. folder
        atomic_write_text(f, p["content"], 0o640)                 # 2. file
        self._auditctl(data_logic.audit_add_args(p))              # 3. watch

    def verify(self, p):
        if self.file_for(p["path"]).read_text() != p["content"]:
            return False, {"reason": "honeytoken content mismatch"}
        nonce = uuid.uuid4().hex[:12]
        marks = self.selftests()
        marks.append({"pid": os.getpid(), "key": p["audit_key"], "nonce": nonce, "at": schema.utc_now()})
        _write_json(self.audit_dir / "selftests.json", marks[-50:])
        self.access(p["path"], pid=os.getpid(), comm="mirage-rotate")   # 4. read once
        lines = self.audit_log.read_text().splitlines()[-200:] if self.audit_log.exists() else []
        for ev in data_logic.audit_lines_to_events(lines, self.ctx.host, selftests=[]):
            if ev["details"]["audit_key"] == p["audit_key"] and ev["details"]["pid"] == os.getpid():
                ev["details"]["self_test"] = True
                ev["details"]["selftest_nonce"] = nonce
                self._selftest(ev)
                return True, {"method": "sim auditd", "audit_key": p["audit_key"]}
        return False, {"reason": "audit record for self-test read did not arrive"}

    def _remove(self, p, retired):
        if p["audit_key"] in self.watch_keys():
            self._auditctl(data_logic.audit_remove_args(p))      # 5. watch first ...
        f = self.file_for(p["path"])
        f.unlink(missing_ok=True)                                  # ... then the file
        top = self.ctx.sandbox / "fs"
        d = f.parent
        while d != top and d.is_dir() and not any(d.iterdir()):
            d.rmdir()
            d = d.parent


def build_sim_backend(ctx: SimContext) -> dict:
    return {"network": SimNetwork(ctx), "system": SimSystem(ctx),
            "software": SimSoftware(ctx), "data": SimData(ctx)}
