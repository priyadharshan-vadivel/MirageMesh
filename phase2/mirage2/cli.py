"""mirage-rotate: command line for the rotation service."""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from . import profiles, schema
from .config import load_config
from .rotation.engine import build_engine
from .sinks import count_lines, read_jsonl
from .state import LockBusy, StateError, StateStore

DEFAULT_CONFIG = "config/mirage.yaml"
INTERRUPTED = 130   # Ctrl-C: non-zero so a calling script (demo.sh) stops too


def _parser():
    p = argparse.ArgumentParser(prog="mirage-rotate", description="Mirage Mesh Phase II decoy rotation")
    p.add_argument("--config", default=os.environ.get("MIRAGE_CONFIG"),
                   help=f"YAML config (default: $MIRAGE_CONFIG or ./{DEFAULT_CONFIG} if present)")
    p.add_argument("--home", help="folder for state, logs and the sim sandbox (overrides config)")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("init", help="deploy generation 1 of every decoy layer")
    s.add_argument("--role", required=True, help="host role, e.g. edge_web (stored; used by the selector in M4)")
    s.add_argument("--backend", choices=("sim", "linux"))

    s = sub.add_parser("status", help="generation and active decoys")
    s.add_argument("--json", action="store_true")

    s = sub.add_parser("show", help="details of one layer's active decoy")
    s.add_argument("layer", choices=schema.LAYERS)
    s.add_argument("--reveal", action="store_true", help="show generated decoy passwords and keys")
    s.add_argument("--json", action="store_true")

    s = sub.add_parser("rotate", help="rotate now (make-before-break)")
    s.add_argument("--layer", action="append", choices=schema.LAYERS, help="repeatable; default all layers")
    s.add_argument("--reason", required=True)

    s = sub.add_parser("run", help="rotate on a timer")
    s.add_argument("--interval", type=float, help="seconds between rotations (default from config: 24 h)")
    s.add_argument("--count", type=int, help="stop after this many successful rotations")

    s = sub.add_parser("serve", help="run the Flask web decoy on 127.0.0.1")
    s.add_argument("--port", type=int)

    s = sub.add_parser("watch", help="follow decoy logs; Critical alerts rotate the affected layer")
    s.add_argument("--once", action="store_true", help="read what is there now, then exit")
    s.add_argument("--duration", type=float, help="stop after this many seconds")
    s.add_argument("--cooldown", type=float, help="per-layer cooldown in seconds (default from config: 300)")

    s = sub.add_parser("simulate-attack", help="SIMULATED: write a sandbox audit record as if an attacker read the honeytoken")
    s.add_argument("target", choices=("honeytoken",))
    s.add_argument("--comm", default="cat", help="process name in the fake audit record")
    s.add_argument("--uid", type=int, default=1000)

    s = sub.add_parser("events", help="print recent alert events")
    s.add_argument("--tail", type=int, default=10)
    return p


def _config(args):
    path = args.config
    if path is None and Path(DEFAULT_CONFIG).exists():
        path = DEFAULT_CONFIG
    over = {"home": args.home} if args.home else {}
    if getattr(args, "backend", None):
        over["backend"] = args.backend
    cfg = load_config(path, over)
    # an existing deployment keeps the backend it was initialised with
    store = StateStore(cfg.home / "state.json")
    if args.cmd != "init" and store.exists():
        cfg.data["backend"] = store.load()["backend"]
    return cfg


def _yn(b):
    return "yes" if b else "NO"


def cmd_init(args, cfg):
    eng = build_engine(cfg)
    res = eng.init(role=args.role)
    if not res.ok:
        print(f"init FAILED at {res.failed_step}: {res.error}  backend={cfg.backend}")
        return 1
    print(f"initialised generation {res.generation} on {cfg.host} role={args.role}  backend={cfg.backend}")
    for l, d in res.details["verify"].items():
        print(f"  {l:9s} {schema.decoy_id(l, res.generation)}  self-test ok via {d.get('method')}")
    return 0


def _summary_line(layer, s):
    if layer == "network":
        return f"port {s['port']}, {s['banner']}, host {s['hostname']}"
    if layer == "system":
        return "accounts " + ", ".join(s["accounts"])
    if layer == "software":
        return f"route {s['route']} ({s['template']})"
    return f"file {s['path']} (watch {s['audit_key']})"


def cmd_status(args, cfg):
    eng = build_engine(cfg)
    st = eng.status()
    logs = cfg.home / "logs"
    st["events"] = {"stored": count_lines(logs / "events.jsonl"),
                    "quarantined": count_lines(logs / "quarantine.jsonl"),
                    "selftests": count_lines(logs / "selftest.jsonl")}
    if args.json:
        print(json.dumps(st, indent=2))
        return 0
    print(f"backend={st['backend']}  host={st['host']}  role={st['role']}")
    print(f"generation: {st['generation']}")
    lr = st["last_rotation"]
    if lr:
        print(f"last rotation: {lr['action']} ({lr['reason']}) at {lr['at']}")
    if st["pending"]:
        print("WARNING: a half-finished rotation is pending; it is cleaned up on the next rotate")
    print(f"{'LAYER':9s} {'DECOY ID':15s} {'LIVE':5s} {'MONITORED':10s} {'RETIRING':16s} SUMMARY")
    for l, d in st["layers"].items():
        live = d["backend_current"] == d["decoy_id"]
        print(f"{l:9s} {d['decoy_id']:15s} {_yn(live):5s} {_yn(d['monitored']):10s} "
              f"{','.join(d['retiring']) or '-':16s} {_summary_line(l, d['summary'])}")
    e = st["events"]
    print(f"{len(st['layers'])} active decoys; events: {e['stored']} stored, {e['quarantined']} quarantined, "
          f"{e['selftests']} self-tests")
    return 0


def cmd_show(args, cfg):
    eng = build_engine(cfg)
    st = eng.store.load()
    layer = args.layer
    p = st["layers"][layer]["active"]
    shown = p if args.reveal else profiles.redact(p)
    b = eng.backend[layer]
    if args.json:
        print(json.dumps(shown, indent=2))
        return 0
    print(f"[{layer}] {p['decoy_id']}  generation {p['generation']}  created {p['created_at']}  backend={cfg.backend}")
    if layer == "network":
        print(f"  ssh banner : {shown['banner']}")
        print(f"  hostname   : {shown['hostname']}")
        print(f"  fake OS    : {shown['os']} / kernel {shown['kernel']} {shown['arch']}")
        print(f"  port       : {shown['port']}")
        for c in shown["credentials"]:
            print(f"  credential : {c['username']} / {c['password']}")
        if cfg.backend == "sim":
            print(f"  redirect   : {b.redirect()}  (backend=sim: file, no real port forward)")
            print(f"  cowrie log : {b.cowrie_log(p['decoy_id'])}")
            print("  container  : not started (backend=sim); command recorded in docker_run.json")
    elif layer == "system":
        for a in shown["accounts"]:
            print(f"  account    : {a['name']} uid={a['uid']} shell={a['shell']} "
                  f"locked={a['password_locked']} sudo={a['sudo']} groups={a['groups'] or 'none'}")
        print(f"  pool       : {', '.join(shown['pool'])} (all names are watched, active or not)")
        if cfg.backend == "sim":
            print(f"  passwd     : {b.passwd}  (backend=sim: sandbox file, no real user created)")
            print(f"  accounts   : {', '.join(sorted(b.accounts()))}")
    elif layer == "software":
        print(f"  route      : {shown['route']}")
        print(f"  template   : {shown['template']}  title: {shown['title']}")
        if cfg.backend == "sim":
            r = b.routes()
            print(f"  served     : active={sorted(r['active'])} retired={sorted(r['retired'])}")
            print("  web server : real Flask (mirage-rotate serve), 127.0.0.1 only")
    elif layer == "data":
        print(f"  honeytoken : {shown['path']}  ({shown['kind']})")
        print(f"  audit key  : {shown['audit_key']}")
        if cfg.backend == "sim":
            f = b.file_for(p["path"])
            print(f"  file       : {f}  exists: {'yes' if f.exists() else 'no'}  (backend=sim: inside sandbox)")
            print(f"  watches    : {sorted(b.watch_keys())}  (backend=sim: no real auditctl)")
        if args.reveal:
            print("  content    :")
            for line in p["content"].splitlines():
                print(f"    {line}")
        else:
            print(f"  content    : {shown['content']}  (use --reveal)")
    retiring = [r["decoy_id"] for r in st["layers"][layer]["retiring"]]
    if retiring:
        print(f"  retiring   : {', '.join(retiring)} (still monitored until grace period ends)")
    return 0


def cmd_rotate(args, cfg):
    eng = build_engine(cfg)
    res = eng.rotate(layers=args.layer, reason=args.reason)
    if not res.ok:
        print(f"rotation FAILED at {res.failed_step}: {res.error}")
        print(f"old decoys kept active and monitored (generation {res.generation})  backend={cfg.backend}")
        return 1
    print(f"rotated {', '.join(res.layers)} -> generation {res.generation} (reason: {res.reason})  "
          f"backend={cfg.backend}")
    return 0


def cmd_run(args, cfg):
    from .rotation.triggers import Timer, run_loop
    eng = build_engine(cfg)
    eng.store.load()     # fail early if not initialised
    interval = args.interval or cfg["rotation"]["interval_seconds"]
    timer = Timer(interval, cfg["rotation"]["jitter_fraction"])
    try:
        run_loop(eng, timer, count=args.count, out=lambda s: print(s, flush=True))
    except KeyboardInterrupt:
        print("stopped")
        return INTERRUPTED
    return 0


def cmd_serve(args, cfg):
    from .pipeline import Pipeline
    from .web import FileRouteTable, serve
    home = cfg.home
    port = args.port or cfg["web"]["port"]
    srv = serve(FileRouteTable(home / "run" / "web_routes.json"), Pipeline(home / "logs"),
                host=cfg.host, web_cfg=cfg["web"], nonce_path=home / "run" / "selftest_nonces.json",
                bind=cfg["web"]["bind"], port=port)
    print(f"web decoy (real Flask) listening on http://{cfg['web']['bind']}:{srv.server_port} ; "
          f"routes from {home / 'run' / 'web_routes.json'} (backend={cfg.backend}) ; "
          f"alerts -> {home / 'logs' / 'events.jsonl'}", flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        return INTERRUPTED
    return 0


def cmd_watch(args, cfg):
    from .collector import Collector, run_collector
    from .rotation.triggers import CriticalTrigger
    eng = build_engine(cfg)
    eng.store.load()     # fail early if not initialised
    out = lambda s: print(s, flush=True)  # noqa: E731
    cooldown = cfg["triggers"]["cooldown_seconds"] if args.cooldown is None else args.cooldown
    trig = CriticalTrigger(eng, cooldown_seconds=cooldown, out=out)
    col = Collector(eng, trigger=trig, out=out)
    out(f"watching cowrie, auth.log, audit and web events; cooldown {cooldown:g}s per layer  backend={cfg.backend}")
    try:
        stats = run_collector(col, poll=cfg["triggers"]["poll_seconds"], once=args.once, duration=args.duration)
    except KeyboardInterrupt:
        out("stopped")
        return INTERRUPTED
    out(f"collector: {stats['ingested']} events ingested from logs, {stats['seen']} alerts checked, "
        f"{stats['selftests_skipped']} self-tests skipped, {stats['quarantined']} quarantined")
    return 0


def cmd_simulate_attack(args, cfg):
    import random
    if cfg.backend != "sim":
        print("error: simulate-attack only exists on backend=sim", file=sys.stderr)
        return 2
    eng = build_engine(cfg)
    d = eng.backend["data"]
    p = eng.store.load()["layers"]["data"]["active"]
    # a pid that is not a registered rotation self-test, as a real attacker's would be
    taken = {int(m["pid"]) for m in d.selftests()}
    pid = random.choice([x for x in range(20000, 60000) if x not in taken])
    d.access(p["path"], pid=pid, comm=args.comm, uid=args.uid)
    print(f"SIMULATED ATTACK (backend=sim): process '{args.comm}' pid={pid} uid={args.uid} "
          f"read honeytoken {p['path']} ({p['decoy_id']})")
    print(f"  sandbox file : {d.file_for(p['path'])}")
    print(f"  audit record : appended to {d.audit_log} with key {p['audit_key']}")
    print("  nothing real was read and no real audit rule exists; run `mirage-rotate watch` to process it")
    return 0


def cmd_events(args, cfg):
    evs = read_jsonl(cfg.home / "logs" / "events.jsonl")
    print(f"{len(evs)} events in {cfg.home / 'logs' / 'events.jsonl'}")
    for e in (evs[-args.tail:] if args.tail > 0 else []):
        d = e["details"]
        extra = ""
        if e["layer"] == "software":
            extra = f"route={d.get('route')} retired={d.get('retired')}"
        print(f"  {e['timestamp']} {e['severity']:8s} {e['layer']:8s} {e['event_type']:17s} "
              f"{e['technique_id']} decoy={e['decoy_id']} src={e['source_ip']} {extra}")
    return 0


COMMANDS = {"init": cmd_init, "status": cmd_status, "show": cmd_show, "rotate": cmd_rotate,
            "run": cmd_run, "serve": cmd_serve, "events": cmd_events, "watch": cmd_watch,
            "simulate-attack": cmd_simulate_attack}


def main(argv=None) -> int:
    args = _parser().parse_args(argv)
    try:
        cfg = _config(args)
        return COMMANDS[args.cmd](args, cfg)
    except (StateError, LockBusy, NotImplementedError, ValueError, RuntimeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
