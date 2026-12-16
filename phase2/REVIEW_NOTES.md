# Mirage Mesh Phase II: First Review Notes

These notes describe only what is in this code (git tag `first-review`).
Milestones M0 to M4 are built. Everything except the web decoy runs on the
**sim backend**, which uses sandbox files instead of real system changes.

Checked before tagging:
- the full test suite: **442 passed**
- `scripts/demo.sh` run 3 times from a clean state: all 3 passed with the same result

Saved output: `results/final_pytest_output.txt`, `results/final_demo_output.txt`.

---

## 1. Set up on a new laptop

**You need:**
- Linux, or Windows with WSL. macOS should work but was not tested.
- Python 3.12 or newer. This code was tested on Python 3.13.
- `curl`.
- Internet access once, to install Flask, PyYAML and pytest.

**Steps:**

```bash
unzip mirage-mesh-phase2.zip
cd mirage-mesh-phase2
python3 -m venv .venv
. .venv/bin/activate
pip install -e ".[test]"
pytest -q                 # expect: 442 passed (about 15 s)
./scripts/demo.sh         # full demo (about 50 s)
```

**If `./scripts/demo.sh` says `Permission denied`:** some unzip tools drop the
"executable" flag. Use `unzip` as shown above, or run `bash scripts/demo.sh`.

**Do this the night before:**
- Run all the steps once.
- Activate the venv again in every new terminal: `. .venv/bin/activate`.
- Run every command from the project folder (`mirage-select` reads `config/roles.yaml` from there).

### If the port is busy

The web decoy uses `127.0.0.1:8080`. When it is taken, `demo.sh` stops at once and prints:

```
port 8080 is already in use; set PORT=... and retry
```

**Fix 1, fastest:** use another port.

```bash
PORT=8090 ./scripts/demo.sh
```

**Fix 2:** find what holds the port.

```bash
ss -ltnp 'sport = :8080'                 # Linux
lsof -iTCP:8080 -sTCP:LISTEN             # macOS / Linux
```

**Fix 3:** it may be left over from our own demo or rehearsal.

```bash
pkill -f demo-run/demo.yaml
pkill -f review-run/review.yaml
```

Ctrl-C stops the demo cleanly at any step and frees the port. We tested this, including during the timer step.

**For the manual demo (section 2):** change **both** `port` and `verify_url` in `review-run/review.yaml`.
- If `verify_url` points at another program on that port, every rotation is cancelled with the message `new route answered 404`.
- That is the fail-closed rule working, not a crash.

---

## 2. Five-minute live demo (typed by hand)

**Before the panel arrives:**
- Open **three terminals** in the project folder.
- In each one, run `. .venv/bin/activate`.
- Create the config once, in any terminal:

```bash
rm -rf review-run && mkdir review-run
cat > review-run/review.yaml <<EOF
home: $PWD/review-run
rotation:
  retire_grace_seconds: 0
web:
  port: 8080
  verify_url: http://127.0.0.1:8080
EOF
```

Then, in **every** terminal:

```bash
export MIRAGE_CONFIG=$PWD/review-run/review.yaml
```

Routes, ports, banners and file paths are chosen at random, so yours will differ from the examples below.

### 0:00 – Terminal 1: start the web decoy

| Type | `mirage-rotate serve` |
|---|---|
| **You see** | `web decoy (real Flask) listening on http://127.0.0.1:8080 ...` |
| **Say** | "The web decoy is a real Flask server, bound to localhost only." |

Wait for that line before going on.

### 0:15 – Terminal 3: run the tests

| Type | `pytest -q` |
|---|---|
| **You see** | `442 passed` |
| **Say** | "Every feature was written test-first. These cover the schema, rotation, failures, crashes and the live web server." |

### 0:35 – Terminal 3: deploy generation 1

| Type | `mirage-rotate init --role edge_web` |
|---|---|
| **You see** | Four lines, each ending `self-test ok`. The software line says `via http`. |
| **Say** | "Each new decoy is tested before it goes live. We touch it and check that the alert really arrives." |

### 0:50 – Terminal 2: start the collector

| Type | `mirage-rotate watch` |
|---|---|
| **You see** | `watching cowrie, auth.log, audit and web events; cooldown 300s per layer backend=sim` |

Leave this terminal visible for the rest of the demo.

### 1:00 – Terminal 3: status

| Type | `mirage-rotate status` |
|---|---|
| **You see** | `generation: 1`, four layers, LIVE yes, MONITORED yes |
| **Say** | "Four decoy layers: network (fake SSH), system (decoy accounts), software (web page) and data (fake credential file)." |

### 1:20 – Terminal 3: visit the decoy page

```bash
ROUTE=$(mirage-rotate show software --json | python3 -c "import json,sys; print(json.load(sys.stdin)['route'])")
curl -s -o /dev/null -w "%{http_code}\n" http://127.0.0.1:8080$ROUTE
mirage-rotate events --tail 1
```

- **You see:**
  - `200`
  - one `high software admin_scan T1595` event with `retired=False`
  - Terminal 2 shows an `ALERT high software ...` line
- **Say:** "Nothing links to this page, so any visit is an attacker exploring."

### 1:50 – Terminal 3: rotate by hand

```bash
mirage-rotate show data
mirage-rotate rotate --reason manual
```

- **You see:** `rotated network, system, software, data -> generation 2`
- **Say:** "Make-before-break. The new decoy and its monitoring start beside the old one, get tested, and only then take over. If any step fails, the old decoy stays."

### 2:20 – Terminal 3: the old route

```bash
curl -s -o /dev/null -w "%{http_code}\n" http://127.0.0.1:8080$ROUTE
mirage-rotate events --tail 1
```

- **You see:** `404`, and the event shows `decoy=software-g0001 ... retired=True`
- **Say:** "The attacker gets a normal 'not found', but we still get an alert. Anyone using an old path is using old information."

### 2:45 – Terminal 3: the new route and the new honeytoken

```bash
NEW=$(mirage-rotate show software --json | python3 -c "import json,sys; print(json.load(sys.stdin)['route'])")
curl -s -o /dev/null -w "%{http_code}\n" http://127.0.0.1:8080$NEW
mirage-rotate show data
```

- **You see:** `200`, and a new honeytoken path with `exists: yes`
- **Say:** "The path, banner, accounts and fake keys all changed."

### 3:10 – Terminal 3: simulated attacker reads the honeytoken

```bash
mirage-rotate simulate-attack honeytoken
```

- **You see:** `SIMULATED ATTACK (backend=sim) ...`
- **Then in Terminal 2:**
  - `ALERT critical data honeytoken_access`
  - `TRIGGER ... evidence saved to ...`
  - `ROTATED data -> generation 3`
- **Say:** "This is labelled SIMULATED: it writes a sandbox audit record, nothing real. The collector raises a Critical alert, saves evidence first, then rotates only the data layer, with no human involved."

### 3:50 – Terminal 3: nine more attacks

```bash
mirage-rotate status
for i in $(seq 9); do mirage-rotate simulate-attack honeytoken > /dev/null; done
mirage-rotate status
```

- **You see:**
  - `generation: 3` both times
  - Terminal 2 shows 9 `MERGED ... (cooldown 300s, ...s left)` lines
- **Say:** "Ten Critical alerts inside the 300-second cooldown cause exactly one rotation. An attacker cannot force endless rotations."

### 4:20 – Terminal 3: the selector

```bash
mirage-select --role edge_web
mirage-select --role internal_data
```

- **You see:**
  - edge_web: network 0.65, software 0.30
  - internal_data: system 0.55, data 0.30
- **Say:** "The selector picks decoys by host role using ATT&CK. The weights are our own starting values, not MITRE figures, and the output says so."

### 4:45 – Close

- **Say:** "Only the web decoy is real today. Network, system and data run on the sim backend. The real Linux backend is milestone M6."
- Then press Ctrl-C in Terminals 1 and 2.

**If the live demo fails:** run `./scripts/demo.sh`. It does all of the above on its own, plus two timer rotations.
- It takes about 50 s.
- Use `SKIP_TIMER=1` to cut it to a few seconds.
- If even that fails, show `results/final_demo_output.txt`.

---

## 3. One-minute version

```bash
SKIP_TIMER=1 ./scripts/demo.sh
```

It runs everything in a few seconds. While it prints, point at three things:

1. **Step 4:** the old route gives `HTTP 404` but still alerts (`retired: true`).
   Say: "Rotation without losing detection."
2. **Step 8:** `SIMULATED ATTACK` leads to `ROTATED data -> generation 3`, with evidence saved.
   Say: "A Critical alert rotates the attacked layer by itself."
3. **Step 9:** `MERGED lines: 9 critical rotations: 1`.
   Say: "The cooldown stops forced rotation."

End with: "442 tests pass. Everything except the web page is simulated today."

---

## 4. Modules

All files are under `mirage2/` unless a path is shown.

- **`schema.py`:** Defines the 13-field `DecoyAlertEvent`, version 1.0, with closed word lists. It rejects missing, extra or wrong fields and any field that looks like a password. The field names are provisional because Phase I code was not available.
- **`phase1_adapter.py`:** The only file that will talk to Phase I. Today it maps every field name to itself. When we join Phase I, only this file and `schema.py` should change.
- **`pipeline.py`:** Validates, stores and passes on each event. Invalid input goes to `quarantine.jsonl` with passwords hidden; it is never silently dropped. Self-test events go to a separate `selftest.jsonl`.
- **`sinks.py`:** Writes one JSON line per event and calls `fsync` every time. It reads files safely even if the last line was cut off by a crash.
- **`profiles.py`:** Creates a new random decoy for each layer: SSH banner, port and credentials; accounts; web route and login page; honeytoken path and fake keys. All secrets are generated. Each rotation changes them from the previous generation.
- **`state.py`:** Saves the state file safely (temporary file, `fsync`, then replace), so a crash never leaves a half-written file. It also provides the lock that allows only one rotation at a time.
- **`rotation/engine.py`:** The make-before-break rotation: lock, generate, validate, prepare, verify, switch, commit, then retire. Any failure rolls back and keeps the old decoy. After a crash it finishes or undoes the half-done rotation.
- **`rotation/network.py`, `system.py`, `software.py`, `data.py`:** Per-layer logic: render the Cowrie settings and account lines, and read the Cowrie JSON, `auth.log` and audit logs. Account matching is whole-word, so `sys-check2` does not match `sys-check`.
- **`backends/sim.py`:** Runs all four layers inside a sandbox folder, without root. It records what the real backend would run, for example the `docker run` command.
- **`backends/linux.py`:** A placeholder that refuses to run. The real Linux backend is M6.
- **`web.py`:** The real Flask decoy. One catch-all route plus a route table that swaps when the routes file changes, so it never needs a restart. It handles old routes (404 plus alert), brute force, the rate limit (limited requests are still logged), and the self-test check (loopback only, with a one-time code).
- **`monitors.py`:** Follows a growing log file. It reads only complete lines, remembers its place across restarts, and copes with log rotation.
- **`collector.py`:** The `watch` command. It reads the Cowrie, `auth.log` and audit logs, stores events, and passes every stored event, including web events, to the trigger once. Self-tests are skipped only when both the PID and a registered marker match.
- **`rotation/triggers.py`:** The timer, every N seconds plus a small random delay, and the Critical trigger: evidence first, then rotate that one layer, with a 300 s cooldown per layer that is saved to disk.
- **`evidence.py`:** Before a Critical rotation, copies the attacked decoy, the trigger event and related events into `evidence/`, as private files with SHA-256 checksums.
- **`selector.py` + `config/roles.yaml`:** Greedy ATT&CK coverage: each round, pick the layer that adds the most weight not yet covered. It checks that the weights are valid and add up to 1.
- **`cli.py`:** The `mirage-rotate` commands: `init`, `status`, `show`, `rotate`, `run`, `serve`, `watch`, `simulate-attack` and `events`.
- **`scripts/demo.sh`:** The full demo from a clean state. It starts and stops its own background servers.

---

## 5. Likely panel questions

**1. What is simulated?**
- The SSH honeypot: no Cowrie container runs.
- Decoy accounts: written to sandbox passwd and shadow files.
- auditd: watches are a sandbox table, and the audit records are written by our code.
- The attacker in the demo: `simulate-attack` writes one sandbox audit record and is labelled SIMULATED.

The Flask web decoy is real, and so are the rotation engine, state, rollback, collector, trigger, evidence and selector. Every simulated output prints `backend=sim`.

**2. Why 442 tests? (The count was 439 at M4.)**
- There are 164 test functions. Many run several times with different inputs: every layer, every failure step, and 20 random seeds per profile rule. That gives 442 cases.
- The 3 cases added after M4 cover a reliability fix: Ctrl-C now stops the demo cleanly.
- The tests include killing the process in the middle of a rotation and checking recovery, and sending web requests during rotations to prove there is no monitoring gap.
- We count them separately from Phase I's 109.

**3. Why does the old route still alert?**
After rotation the old path returns a normal 404, so it looks gone. But nothing links to it, so only someone with old reconnaissance would visit. That request is logged as an alert with `retired=true`. Old routes stay as tripwires.

**4. What if an attacker triggers many alerts?**
- Each layer has a 300-second cooldown, saved to disk so a restart doesn't reset it. Alerts inside it are merged into the last rotation; we tested 10 alerts giving exactly 1 rotation.
- The other layers are not affected.
- The web decoy also limits each IP to 30 requests a minute, but still logs the limited requests.

**5. Could an attacker fake a "self-test" to hide?**
- No. A self-test counts only when the process ID and a marker registered by the rotation service both match.
- For the web decoy it must come from localhost with a fresh one-time code.
- We found and fixed a case where log text alone was trusted, and there is a test for it.

**6. Where do the ATT&CK weights come from?**
They are our own starting values in `config/roles.yaml`. They are not official MITRE figures, because MITRE does not publish a likelihood per technique. The method is inspired by Zambianco et al. (2025), not a copy of it. We plan to tune the weights with live data.

**7. Why doesn't the selector control deployment yet?**
M4 only asked for the selector, its config and its tests. `init` still deploys all four layers, so the demo can show every layer. Connecting the two is a planned next step, and it matters most once the real Linux backend (M6) exists.

**8. Is there a moment when a decoy is live but not monitored?**
No, by design. The new decoy's monitoring starts before the new decoy goes live, and the old one keeps being watched until it is retired. One test checks this at every backend call. Another sends continuous web requests during rotations and checks that every request produced an alert.

**9. What if a rotation fails or the machine crashes halfway?**
- A failed step rolls back and keeps the old decoy. We test a failure at every step on every layer.
- The state file is written atomically.
- On restart, a half-done rotation is finished if every switch had happened, otherwise undone. We test this by killing the process with `kill -9` at each step.

**10. Did the event schema change from Phase I?**
- It is still 13 fields, version 1.0. The generation number goes inside `decoy_id` (for example `data-g0003`), not into a 14th field.
- The field names are provisional because the Phase I code was not available. When we join Phase I, only `phase1_adapter.py` and `schema.py` change.

---

## 6. Real, simulated and pending work

| Area | Real now | Simulated (`backend=sim`) | Pending |
|---|---|---|---|
| Event schema and pipeline (M0) | Validation, quarantine, fsync log | – | Compare with the real Phase I schema |
| Rotation engine (M1) | Make-before-break, rollback, lock, crash recovery | – | – |
| L1 network | Profile, Cowrie settings, Cowrie log reader | No container; redirect is a file | Docker Cowrie (M6) |
| L2 system | Profile, whole-word `auth.log` reader | Accounts in sandbox passwd/shadow | Real accounts, PAM hook (M6) |
| L3 software | Flask decoy, route swap, alerts, rate limit | – | – |
| L4 data | Honeytoken files (in the sandbox), audit reader | No `auditctl`; sim audit records | Real auditd watches (M6) |
| Timer and CLI (M2) | Timer with random delay, all commands | – | systemd service (M9) |
| Critical trigger (M3) | Collector, cooldown, merging, evidence, single-layer rotation | The attacker (`simulate-attack`); log sources other than web | – |
| Selector (M4) | Greedy ATT&CK selection, parity test | – | Selector driving `init`; Wazuh part of the parity test (M7) |
| Containment (M5) | – | – | Dry-run response policy, allowlist |
| Linux backend (M6) | – | – | Docker, useradd, auditd, nftables, PAM |
| Wazuh and multi-host (M7, M8) | – | – | Rules, correlation, 3 nodes + manager |
| Validation and packaging (M9, WP5) | – | – | Live traffic, red-team study, install/uninstall |

### Assumed values to confirm

These are not in the Phase II document:
- **Schema:** the field names; the severities of `file_download`, `privilege_attempt` and retired routes; the kill-chain stage names.
- **Thresholds:** brute force at 5 failures in 60 s; rate limit of 30 requests a minute; scanning at 20 unknown paths a minute.
- **Timing:** grace period 300 s (0 in the demo); cooldown 300 s per layer; timer delay up to 5%.
- **Trigger rules:** a visit to the decoy page is logged as `admin_scan`; a failed rotation does not start the cooldown.
