# Mirage Mesh Phase II: rotating decoys (milestones M0–M4)

A defensive cyber-deception project for our own lab VMs. The specification is in
`MIRAGE_MESH_PHASE2_BUILD.md`. This build covers **M0 to M4 only**.

Everything runs on the **sim backend**: no root, no `sudo`, and no changes to real users,
PAM, `auditd` or the firewall. The **Flask web decoy is real**. It listens on
`127.0.0.1` only.

## Setup

```bash
python3 -m venv .venv
. .venv/bin/activate
pip install -e ".[test]"
```

Requires Python 3.12 or newer (tested here on 3.13), with Flask 3.1, PyYAML and pytest.

## Run

```bash
pytest -q                     # all tests
./scripts/demo.sh             # review demo from a clean state (~1 min; SKIP_TIMER=1 for ~5 s)
```

Manual use (state goes to `./var` unless `--home` or `config/mirage.yaml` says otherwise):

```bash
mirage-rotate init --role edge_web --backend sim
mirage-rotate serve &                        # real Flask decoy on 127.0.0.1:8080
mirage-rotate status
mirage-rotate show network|system|software|data [--reveal]
mirage-rotate rotate [--layer data] --reason manual
mirage-rotate run --interval 20              # timer rotation; Ctrl-C to stop
mirage-rotate events --tail 10
mirage-rotate watch &                        # M3: follow logs; Critical alert -> evidence -> rotate that layer
mirage-rotate simulate-attack honeytoken     # M3: SIMULATED attacker read (sandbox audit record only)
mirage-select --role edge_web [--budget 2] [--json]   # M4: ATT&CK-based layer choice
```

`serve`, `events`, `watch` and `simulate-attack` are additions to the CLI in section 7.

## Layout

| Path | What |
|---|---|
| `mirage2/schema.py` | Provisional 13-field `DecoyAlertEvent` and validation |
| `mirage2/phase1_adapter.py` | Only file that will touch Phase I (identity map for now) |
| `mirage2/pipeline.py`, `sinks.py` | validate → store → dispatch, quarantine, fsync writer |
| `mirage2/profiles.py` | Profile generator for each layer (generated fake secrets only) |
| `mirage2/state.py` | Atomic state file (temp, fsync, `os.replace`) and rotation lock |
| `mirage2/rotation/engine.py` | Make-before-break engine, rollback, crash recovery |
| `mirage2/rotation/{network,system,software,data}.py` | Rendering, log parsing and sample event for each layer |
| `mirage2/backends/sim.py` | Sandbox backend for all four layers |
| `mirage2/backends/linux.py` | Placeholder that refuses to run (M6) |
| `mirage2/web.py` | Flask decoy: catch-all route and a swappable `RouteTable` |
| `mirage2/monitors.py` | Log follower (partial lines, log rotation) |
| `mirage2/collector.py` | M3: follows Cowrie, auth.log, audit and web events; feeds pipeline and trigger |
| `mirage2/rotation/triggers.py` | Timer (M2) and Critical-alert trigger with per-layer cooldown (M3) |
| `mirage2/selector.py`, `config/roles.yaml` | M4: greedy ATT&CK coverage per host role (our weights, not MITRE's) |
| `mirage2/evidence.py` | M3: evidence copy (profile + related events) before a Critical rotation |

Files under the home folder:
- `state.json`
- `logs/events.jsonl`, `quarantine.jsonl`, `selftest.jsonl`, `rotation.jsonl`
- `run/web_routes.json`
- `sandbox/` (sim Cowrie folders, sim passwd/shadow and auth.log, sim audit rules and log, honeytoken files under `sandbox/fs/`)

## Simulated vs real

See the `backend=sim` markers in every command's output.

| Layer | Real | Simulated (`backend=sim`) |
|---|---|---|
| L1 network | Profile, `COWRIE_*` env, `userdb.txt`, Cowrie JSON parser | No Docker container. Redirect is a file. Self-test writes a Cowrie-format log line |
| L2 system | Profile, whole-word `auth.log` parser | Accounts in a sandbox passwd/shadow. `auth.log` is a sandbox file |
| L3 software | Flask server, route swap, alerts, rate limit, brute force | Nothing. The routes file just lives in the home folder |
| L4 data | Honeytoken files (inside the sandbox), auditd record parser | No `auditctl`. Watches are a sandbox table. Audit records are written by the sim |
| M3 trigger | Collector, Critical trigger, cooldown, merging, evidence copy, rotation | The attacker: `simulate-attack` writes an audit record; nothing real is read |
| M4 selector | Greedy ATT&CK selection and validation | Nothing. The weights are our own values, not measured |
