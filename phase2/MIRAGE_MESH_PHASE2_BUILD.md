# Mirage Mesh Phase II: Complete Build Manual

**Project:** Mirage Mesh Phase II: Adaptive Multi-Host Cyber Deception, Automated Containment, and Live-Traffic Validation for Linux
**Team:** Batch 03, SKCET, CSE (Cyber Security)
**Scope:** Phase II only, as a standalone project. Phase I is joined later through one adapter file (section 13).
**Use:** Put this file in the root of a new empty repository. Humans read sections 1 to 4. Claude Code follows the whole file, one milestone at a time, using the prompts in section 12.

Items marked **[ASSUMPTION]** are not stated in the Phase II document. Check them against the Phase I code or the paper.

---

## 1. What we must develop

| WP | What to build | Finished when |
|---|---|---|
| WP1 | `mirage-rotate`: a service that changes the decoys on a timer and after Critical alerts | All 4 layers rotate, with no moment when a decoy is live but unmonitored |
| WP2 | Decoy selector: picks decoys by host role using MITRE ATT&CK | Edge host gets network + software; data host gets system + data |
| WP3 | Containment: rate limit, IP block, session kill, allowlist | Each severity causes the right action; allowlisted IPs are never blocked |
| WP4 | Multi-host: 3–4 nodes, central Wazuh Manager, cross-host correlation, faster log writing | One attacker touching 2 hosts gives one correlated alert |
| WP5 | Live-traffic test and red-team study | Real measurements collected from real runs |
| WP6 | Packaging, documentation, thesis results | Installs on a clean VM from the README |

The four decoy layers:

| Layer | Phase I (fixed) | Phase II (rotating) |
|---|---|---|
| L1 network | Cowrie SSH, fixed banner, port and credentials | Rotated banner, port and credentials |
| L2 system | `backup-admin` account | Pool: `admin-service`, `deploy-key`, `sys-check` |
| L3 software | Flask page at `/admin` | `/portal`, `/console`, `/v1/management`, different login pages, scanner rate limit |
| L4 data | `/opt/backup/.aws/credentials` | New fake credential paths, with `auditd` watches moved safely |

---

## 2. For the First Review: build this first

WP1 is the work the diary reports for weeks 3 and 4, so WP1 is what the panel can ask to see.

| Priority | Build | Milestones |
|---|---|---|
| **Must** | Schema, pipeline, rotation of all 4 layers, timer, CLI, tests, demo script | M0, M1, M2 |
| **Should** | Rotation after a Critical alert; decoy selector | M3, M4 |
| **Show as design only** | Containment in dry-run mode | M5 |
| **Do not attempt before the review** | Wazuh cluster, PAM hooks, live firewall blocking, red-team study | M6 to M9 |

Stop adding features once the Must row passes its tests. Use the remaining time to rehearse.

### Diary claim → proof to show

| Diary entry | Command that proves it |
|---|---|
| Week 3: `mirage-rotate` with time-based rotation | `mirage-rotate run --interval 20` and watch the generation number rise |
| Week 3: Cowrie banner, port and credential rotation | `mirage-rotate show network` before and after a rotation |
| Week 3: pool of decoy accounts | `mirage-rotate show system` |
| Week 4: changing Flask routes | `curl` the old path (404, still alerts) and the new path (200) |
| Week 4: honeytoken path rotation | `mirage-rotate show data`; the old file is gone and the new one exists |
| Week 4: `auditd` reload during rotation | `sudo auditctl -l` before and after, on a real VM |
| Week 4: `pytest` checks on new profiles | `pytest -q` |

If a row cannot be shown, correct that diary line before it is signed. Do not present a simulated result as a real one.

### Demo order (about 5 minutes)

1. `pytest -q`: tests pass.
2. `mirage-rotate status`: generation 1, four active decoys.
3. Visit the decoy page. An alert appears in `events.jsonl`.
4. `mirage-rotate rotate --reason manual`: generation 2.
5. Old path gives 404 **and still raises an alert**. New path gives 200.
6. Read the new honeytoken. A Critical alert appears and generation 3 starts by itself (needs M3).
7. `mirage-select --role edge_web` and `--role internal_data`: different decoys chosen (needs M4).

Record a screen video of this once it works, as a backup.

---

## 3. Safety rules

1. Use only your own VMs or lab network. Never expose this to the internet during development.
2. Take a VM snapshot before touching `auditd`, PAM, `nftables` or user accounts.
3. Every fake credential is generated. Never place a real key, password or token in a decoy.
4. Decoy accounts get no sudo, no real SSH key, no useful group and a locked password.
5. Containment runs in **dry-run by default**. Live blocking needs `--enforce` and a valid allowlist.
6. Keep a second root console open when editing PAM or the firewall.
7. Never hard-code or invent results. Every number in a report must come from a saved run.

---

## 4. Environment

**Use a real VM for the final system, not WSL.** Phase I reports kernel `6.6.87.2`, which is a WSL2 kernel version. WSL2 uses a custom Microsoft kernel, so `auditd` may not work there. Check before relying on it:

```bash
uname -r                                    # contains "microsoft" = WSL
sudo apt install -y auditd && sudo auditctl -s   # must print status, not an error
```

If `auditctl` fails, use the `sim` backend (section 6) for development and say so in the demo.

```bash
sudo apt update
sudo apt install -y python3-venv git auditd nftables curl jq
python3 -m venv .venv && . .venv/bin/activate
pip install "flask>=3.1" pytest pyyaml
```

- The Phase II document specifies Python 3.14+. Write code that also runs on 3.12 so it is not tied to one machine.
- **Wazuh:** stay on 4.x as the document says. Wazuh 5 uses different server paths and configuration. Run the Manager on **Ubuntu 24.04**, because Wazuh support has said central components are not supported on 26.04. Check the current support page before installing.
- Cowrie runs in Docker (`cowrie/cowrie`). Pin a version tag that you have tested.

---

## 5. Architecture and repository

```text
DECEPTION TIER
  selector --> rotation engine --> L1 Cowrie | L2 accounts | L3 Flask | L4 honeytoken
                     ^                              |
                     |                     DecoyAlertEvent (13 fields)
                     |                              v
PROCESSING TIER      |              validate --> store --> correlate --> respond
                     |                                                      |
                     +------------ Critical alert triggers rotation --------+
```

Rule: the deception tier never imports from the response tier. They communicate only through `DecoyAlertEvent` and the trigger queue.

```text
mirage-mesh-phase2/
  MIRAGE_MESH_PHASE2_BUILD.md
  README.md
  pyproject.toml              # console scripts: mirage-rotate, mirage-select, mirage-respond
  config/
    mirage.yaml               # paths, intervals, backends
    roles.yaml                # ATT&CK weights per host role
    allowlist.yaml            # management networks and tools
  mirage2/
    schema.py                 # DecoyAlertEvent + validation
    phase1_adapter.py         # the ONLY file that touches Phase I
    pipeline.py               # validate, store, quarantine, dispatch
    profiles.py               # generates a new decoy profile
    state.py                  # atomic state file, generations, lock
    rotation/
      engine.py               # prepare, verify, switch, retire, rollback
      network.py  system.py  software.py  data.py
      triggers.py             # timer, Critical trigger, cooldown
    backends/
      base.py  sim.py  linux.py
    selector.py
    response/
      policy.py  allowlist.py  firewall.py  sessions.py
    correlate.py
    sinks.py                  # sync and batched log writers
    cli.py
  wazuh/                      # rules, decoders, active-response script
  systemd/mirage-rotate.service
  scripts/demo.sh  scripts/benchmark.py
  tests/
  results/                    # saved raw output of real runs only
```

---

## 6. Core design

### 6.1 Event schema

The Phase II document fixes: 13 fields, `schema_version` `1.0`, 5 mandatory closed-vocabulary fields. It does **not** list the field names.

**If the Phase I `DecoyAlertEvent` code is available, copy its 13 names exactly and ignore the table below.** Otherwise use this provisional version. **[ASSUMPTION]**

| # | Field | Type | Closed vocabulary |
|---|---|---|---|
| 1 | `schema_version` | str | `1.0` |
| 2 | `layer` | str | `network`, `system`, `software`, `data` |
| 3 | `event_type` | str | see 6.2 |
| 4 | `severity` | str | `medium`, `high`, `critical` |
| 5 | `technique_id` | str | T1046, T1059, T1078, T1105, T1110, T1548, T1552, T1595 |
| 6 | `event_id` | str | UUID4 |
| 7 | `timestamp` | str | UTC, ISO 8601 |
| 8 | `host` | str | |
| 9 | `decoy_id` | str | e.g. `software-g0007` |
| 10 | `kill_chain_stage` | str | |
| 11 | `source_ip` | str or null | null for local activity |
| 12 | `username` | str or null | |
| 13 | `details` | dict | extra data |

Rules:

- Fields 1 to 5 are mandatory. Unknown fields, missing mandatory fields or values outside the vocabulary are rejected.
- **Do not add a 14th field.** The rotation generation goes inside `decoy_id` (`-g0007`).
- Rotation actions are not attacker events. Write them to `rotation.jsonl`, never as `DecoyAlertEvent`.
- Never store a submitted password. Store its length only.

### 6.2 Severity

| Event type | Layer | Severity | Technique |
|---|---|---|---|
| `probe` | network | medium | T1046 |
| `auth_failed` | network, system, software | medium | T1110 |
| `brute_force` (5 failures in 60 s from one IP, configurable) | any | high | T1110 |
| `admin_scan` (repeated scanning, or a retired route) | software | high | T1595 |
| `file_download` | network | high | T1105 |
| `decoy_login` | network, system | critical | T1078 |
| `privilege_attempt` | system | critical | T1548 |
| `shell_command` | network | critical | T1059 |
| `honeytoken_access` | data | critical | T1552 |

The thresholds and the severities of `file_download`, `privilege_attempt` and retired routes are **[ASSUMPTION]**. The rest follows section 5.3 of the Phase II document.

### 6.3 "Fail-closed": the exact meaning

The panel may ask, so use one definition everywhere:

| Failure | Behaviour |
|---|---|
| Invalid event | Not processed. Saved to `quarantine.jsonl` and counted. Never silently dropped |
| Allowlist missing or invalid | No blocking at all. Alert is still stored and an error is raised |
| Source IP missing or invalid | No IP action. Session kill and rotation may still run |
| New decoy fails its check | Rotation is cancelled. The old decoy stays active and monitored |
| Firewall command fails | Error recorded. Never reported as blocked |

### 6.4 Rotation: make before break

This order gives no monitoring gap. Use it for every layer.

```text
1. LOCK      one rotation at a time
2. GENERATE  new profile, generation = old + 1
3. VALIDATE  build a sample event from the profile and check it against the schema
4. PREPARE   start the new decoy AND its monitoring beside the old one
5. VERIFY    touch the new decoy and confirm that the alert arrives (mark it as a self-test)
6. SWITCH    move traffic or state to the new decoy (one atomic step)
7. RETIRE    keep watching the old decoy for a grace period, then remove it
8. COMMIT    write state (temp file, fsync, os.replace) and log to rotation.jsonl
Any failure in steps 2 to 6: remove the new decoy, keep the old one, log the reason
```

On start-up, compare the state file with what is really running and clean up half-finished generations.

### 6.5 Backends

Each layer talks to a backend with the same methods: `prepare`, `verify`, `switch`, `retire`, `rollback`.

- `sim`: works in a sandbox folder without root. Used by tests and on WSL. Its output must show `backend=sim`.
- `linux`: real Docker, accounts, `auditd` and `nftables`. Needs root.

---

## 7. WP1: rotation of each layer

### L1 network (Cowrie)

- Profile: SSH version string, host name, port, and generated user and password pairs for `userdb.txt`.
- Keep the profile believable: the SSH banner, host name and fake OS must agree with each other.
- Configure through environment variables named `COWRIE_<SECTION>_<OPTION>`, for example `COWRIE_HONEYPOT_HOSTNAME`. If you mount `etc/`, also copy `userdb.txt` and `cowrie.cfg.dist` into it, because the mount hides the originals.
- Rotation: start container B on a new port, check that its banner answers, change the redirect from A to B, let A finish its open sessions, stop A.
- Adapter: read Cowrie's JSON log and map each event to `DecoyAlertEvent`. Handle log rotation and partial lines.

### L2 system (decoy accounts)

- Pool: `admin-service`, `deploy-key`, `sys-check`. One or more active per generation.
- Create with a locked password, no sudo and a non-login shell.
- Detect from `auth.log` or the journal, using **whole-word** matching. `sys-check2` must not match `sys-check`.
- Keep detecting **all** pool names, including inactive ones. Any use of them is suspicious.
- PAM hooks are a separate task in M6.

### L3 software (Flask)

**Problem:** Flask does not allow `add_url_rule` after the first request. In Flask 3.1.3 it raises an `AssertionError`. So register one catch-all route and swap a route table. This version has been tested:

```python
import threading
from flask import Flask, abort, render_template_string, request

class RouteTable:
    """Immutable snapshot, swapped in one assignment."""
    def __init__(self, active, retired=()):
        self._snap = (frozenset(active), frozenset(retired))
        self._lock = threading.Lock()
    def snapshot(self):
        return self._snap
    def swap(self, new_active):
        with self._lock:
            old_active, old_retired = self._snap
            new = frozenset(new_active)
            self._snap = (new, (old_retired | old_active) - new)

def create_app(table, emit):
    app = Flask(__name__)
    @app.route("/", defaults={"path": ""}, methods=["GET", "POST"])
    @app.route("/<path:path>", methods=["GET", "POST"])
    def catch_all(path):
        route = "/" + path
        active, retired = table.snapshot()
        if route in active:
            emit(route, request.remote_addr, retired=False)
            return render_template_string("<h1>Sign in</h1>")
        if route in retired:                 # old decoy path: still an alert
            emit(route, request.remote_addr, retired=True)
        abort(404)
    return app
```

- Run one process. With several workers each has its own table, so a swap reaches only one of them.
- Use `request.remote_addr`. Never trust `X-Forwarded-For`.
- Provide at least 3 login templates. Record the username and password **length** only.
- Limit scanners per IP, but still log the requests that were limited.

### L4 data (honeytoken)

- Generate a believable path (such as `/opt/backup/.aws/credentials` or `/srv/deploy/.ssh/id_backup`) and random fake keys.
- The correct order matters:

```bash
# 1. create the folder  2. write the new file  3. add the new watch
sudo auditctl -w /srv/deploy/.aws/credentials -p rwa -k mirage_g0008
# 4. read the file once and confirm the audit record arrives (self-test)
sudo ausearch -k mirage_g0008 --start recent
# 5. only now remove the old watch, then the old file
sudo auditctl -W /opt/backup/.aws/credentials -p rwa -k mirage_g0007
```

- Save the active rules in `/etc/audit/rules.d/mirage.rules` so they survive a reboot.
- If `auditctl -s` shows `enabled 2`, the rules are locked until reboot. Detect this and refuse to rotate.
- Ignore events made by the rotation service itself, matched by process ID **and** self-test marker. Do not ignore all root activity.

### Triggers

- **Timer:** default 24 h, configurable in seconds for the demo, with a small random delay.
- **Critical alert:** rotate immediately, but first save a copy of the old profile and related events as evidence.
- **Cooldown:** default 300 s per layer **[ASSUMPTION]**. Several Critical alerts inside the cooldown cause one rotation. Without this, an attacker could force endless rotations.

### CLI

```text
mirage-rotate init --role edge_web --backend sim|linux
mirage-rotate status
mirage-rotate show network|system|software|data
mirage-rotate rotate [--layer L] --reason TEXT
mirage-rotate run --interval SECONDS
```

`show` hides generated passwords unless `--reveal` is given.

---

## 8. WP2: ATT&CK-based selection

Input: host role and number of decoys allowed. Output: chosen layers, scores and a reason for each.

Coverage, taken from the Phase I mapping:

| Layer | Techniques |
|---|---|
| network | T1046, T1059, T1078, T1105, T1110 |
| system | T1078, T1110, T1548 |
| software | T1110, T1595 |
| data | T1552 |

Starting weights in `config/roles.yaml`. Each row adds up to 1:

| Role | T1595 | T1110 | T1046 | T1078 | T1059 | T1105 | T1548 | T1552 |
|---|---|---|---|---|---|---|---|---|
| `edge_web` | .30 | .30 | .15 | .10 | .05 | .05 | .02 | .03 |
| `internal_data` | .02 | .10 | .05 | .20 | .05 | .03 | .25 | .30 |
| `ssh_bastion` | .02 | .30 | .15 | .25 | .10 | .05 | .10 | .03 |

Method (greedy coverage):

1. Score each layer as the sum of the weights of techniques it covers that are **not covered yet**.
2. Pick the highest score. Mark its techniques as covered.
3. Repeat until the budget is used.

With a budget of 2, these weights give:

| Role | First pick | Second pick |
|---|---|---|
| `edge_web` | network (0.65) | software (0.30) |
| `internal_data` | system (0.55) | data (0.30) |

This matches section 5.2 of the Phase II document.

**Be honest about the weights.** They are our own starting values, not official MITRE figures. MITRE ATT&CK does not publish a likelihood score per technique. Our method is *inspired by* Zambianco et al. (2025); do not claim to reproduce their algorithm unless you have read and implemented it.

Add a parity test: every technique in `roles.yaml`, the adapters and the Wazuh rules must exist in the schema vocabulary, and the reverse.

---

## 9. WP3: containment

| Severity | Action | Default time |
|---|---|---|
| Medium | Log, raise the suspicion score, rate limit the IP | 10 min **[ASSUMPTION]** |
| High | Temporary IP block | 1 h, rising to 4 h for repeats |
| Critical | Block IP, end decoy sessions, trigger rotation | 24 h **[ASSUMPTION]** |

Full host isolation is a manual command only (`mirage-respond isolate --confirm`). An automatic version could cut off a real server.

Order for every event: validate → check allowlist → decide → act → confirm → write an audit record.

### Firewall

This ruleset loads correctly in nftables 1.0.9. It uses `prerouting` because traffic to published Docker ports, such as Cowrie, does not pass through the `input` chain.

```nft
table inet mirage {
    set allow4    { type ipv4_addr; flags interval; elements = { 127.0.0.0/8 } }
    set block4    { type ipv4_addr; flags timeout; }
    set throttle4 { type ipv4_addr; flags timeout; }
    set rate4     { type ipv4_addr; flags dynamic,timeout; timeout 1m; }

    chain guard {
        type filter hook prerouting priority -150; policy accept;
        ip saddr @allow4 accept
        ip saddr @block4 drop
        ip saddr @throttle4 update @rate4 { ip saddr limit rate over 10/minute burst 5 packets } drop
    }
}
```

```bash
sudo nft -c -f mirage.nft        # check only
sudo nft add element inet mirage block4 '{ 203.0.113.7 timeout 1h }'
```

- Blocks expire by themselves through `timeout`.
- Put your own management network in `allow4` **before** enabling `--enforce`.
- Call `nft` with an argument list, never a shell string. Check every IP with Python's `ipaddress` first.
- Add matching IPv6 sets, or state clearly that IPv6 is not covered.

### Sessions

- Cowrie: close the session or restart that container only.
- Decoy accounts: `loginctl terminate-user NAME`, then `pkill -KILL -u NAME`. The name must be in the pool. Refuse any other name.

### PAM (M6, on a snapshot VM only)

Use `pam_exec` to report a session for the decoy accounts. It must never affect normal users. Test a normal login, `sudo` and SSH after every change.

### Wazuh Active Response

Wazuh 4.2 and later send the alert to the script as JSON on standard input. The script only validates and passes it to `mirage-respond`. All decisions stay in `policy.py`, where they are tested.

---

## 10. WP4: multi-host

| Node | Role | Runs |
|---|---|---|
| `manager` | Wazuh Manager 4.x | Rules, correlation, central log store |
| `node1` | `edge_web` | network + software decoys |
| `node2` | `internal_data` | system + data decoys |
| `node3` | `ssh_bastion` | network + system decoys |

The document plans 2 vCPUs and 4 GB for each node. The manager may need more if it also runs the Wazuh indexer and dashboard.

**Rules.** Keep `100200` (base), `100201`–`100204` (layers) and `100210` (critical). Use new IDs from `100220` for cross-host rules **[ASSUMPTION]**.

**Correlation**, written and tested in `correlate.py` first, then as Wazuh rules:

| Pattern | Window | Result |
|---|---|---|
| Same `source_ip` on 2 or more hosts | 10 min | `lateral_recon` |
| Same decoy `username` on 2 or more hosts | 30 min | `credential_reuse` |
| Medium on one host, then Critical on another | 30 min | `lateral_movement` |

Test the Wazuh rules with `wazuh-logtest` on the installed version. Support for "same field" and "different host" conditions differs between versions.

**Off-host logs.** Forward every event to the manager immediately, so an attacker with root on a node cannot erase the only copy.

**Log writing.** Build two writers and compare them with `scripts/benchmark.py`:

- `sync`: `fsync` after every event, as in Phase I.
- `batch`: queue in memory, flush every 50 ms or 100 events. **Critical events are always flushed at once.**

Report throughput, mean and p95 latency, and **how many events are lost** when the process is killed. If the queue is full, slow down and count it. Never drop events silently.

---

## 11. WP5 and WP6: validation and packaging

This needs real time and real people. It cannot be finished by coding alone.

**Live traffic:** run for at least 2 weeks on a lab segment with permission. Include normal admin work such as Ansible and scanning. Report false positives as *count / total observations* with a confidence bound.

**Red-team study:** get written permission. Compare static and rotating decoys with the same tasks and different testers. Record time to first alert, time until the tester recognises a decoy, and number of decoys avoided. State the number of testers.

**DEM score:** take the formula from the paper. The Phase I values fit a simple average of five parts:

```text
DEM = (LC + KC + ID + (1 - FPR) + (1 - NL)) / 5
    = (1.000 + 1.000 + 0.732 + 1.000 + 0.999) / 5 = 0.946
```

This was worked out from the published numbers, so **confirm it against the paper before using it**. 0.946 is a target for Phase II, not a result.

**Packaging:** `pyproject.toml`, systemd unit, install and uninstall scripts, README, sample configuration. The uninstall must remove accounts, watches, firewall table and containers.

---

## 12. Milestones and Claude Code prompts

Run one prompt at a time. Do not start the next until the tests pass, then commit.

**Starter prompt (once):**

```text
Read MIRAGE_MESH_PHASE2_BUILD.md fully. This is a defensive cyber deception project for our own lab VMs.
Follow it as the specification. Work only on the milestone I name. Write tests with the code.
Use the sim backend unless I say linux. Never invent results or hard-code outputs.
If something is marked [ASSUMPTION] or is unclear, tell me before relying on it.
Finish each milestone with: files changed, test output, what is simulated, what is not done.
```

| # | Prompt | Accept when |
|---|---|---|
| **M0** | `Do M0: create the repository in section 5, schema.py, phase1_adapter.py, pipeline.py and sinks.py (sync only). Include quarantine.` | Valid event stored. Each kind of invalid event is quarantined. A 14th field is rejected |
| **M1** | `Do M1: profiles.py, state.py, the rotation engine in 6.4, and the sim backend for all four layers, with rollback.` | A failure injected at each step leaves the old decoy active. State survives a kill |
| **M2** | `Do M2: the real Flask decoy with RouteTable, honeytoken files in a sandbox folder, Cowrie and account profile rendering, timer rotation, the CLI in section 7 and scripts/demo.sh.` | `run --interval 20` raises the generation. Old route gives 404 and an alert. New route gives 200 |
| **M3** | `Do M3: Critical-alert trigger with evidence copy, cooldown and merging of repeated triggers.` | 10 Critical alerts in the cooldown cause exactly 1 rotation |
| **M4** | `Do M4: selector.py, roles.yaml, mirage-select and the ATT&CK parity test from section 8.` | Output matches the table in section 8 |
| **M5** | `Do M5: response policy, allowlist and firewall in dry-run only, as in section 9.` | Allowlisted IP is never acted on. A broken allowlist means no blocking |
| **M6** | `Do M6: the linux backend for auditd, accounts, Cowrie in Docker and nftables with --enforce, then PAM. I am on a snapshot VM.` | Section 7 works on the VM. Normal login and sudo still work |
| **M7** | `Do M7: correlate.py, Wazuh rules 100200-100204, 100210 and 100220+, active response script, and the batch writer with its benchmark.` | Correlation tests pass. `wazuh-logtest` shows the expected rule IDs |
| **M8** | `Do M8: deployment for 3 nodes and one manager, with setup and health-check scripts.` | An attack on 2 nodes gives one correlated alert at the manager |
| **M9** | `Do M9: measurement scripts for section 11, systemd packaging, install, uninstall and README.` | Clean install and full uninstall on a new VM |

**Suggested split for the review:** one person builds M0 to M2 (these depend on each other). The second builds M4, which needs only `schema.py`. The third prepares the slides, Annexure IV, the demo video and the answers in section 14.

### Tests that must exist

- Schema: valid, missing, extra and wrong-vocabulary fields for every layer.
- Rotation: no gap, rollback at each step, two rotations at once, restart after a crash.
- Monitoring gap: send requests continuously during a web rotation. Every request to an active or retired decoy must give an event.
- Look-alikes: `sys-check2` and `my-admin-service` give no alert.
- Triggers: cooldown and merging.
- Policy: every severity, allowlist edges, missing IP, invalid IP.
- Secrets: no submitted password appears in any log file.

Phase I had 109 passing tests. Report the Phase II count separately, as whatever `pytest` prints.

---

## 13. Joining Phase I later

1. Finish Phase II with its own tests passing.
2. Compare the real Phase I schema with `schema.py`. If the names differ, change **only** `phase1_adapter.py` and `schema.py`.
3. Replace the Phase II pipeline with the Phase I `handler.py` → `AlertPipeline`, called through the adapter.
4. Add the response policy as a step **after** the Phase I pipeline, not inside it.
5. Run both test suites. All 109 Phase I tests must still pass without being edited.
6. Re-run the Phase I attack (171) and benign (1,050) sets, and record any change.

---

## 14. Likely review questions

| Question | Answer |
|---|---|
| Why rotate decoys? | A fixed banner, path or file can be recognised and avoided. Rotation makes old knowledge useless |
| Is there a gap while rotating? | No by design: the new decoy is monitored and tested before the old one is removed. We test this with continuous requests |
| Can an attacker force endless rotation? | A cooldown merges repeated alerts into one rotation |
| What if you block an administrator? | The allowlist is checked first. If it cannot be read, nothing is blocked |
| What does fail-closed mean here? | Invalid events are never trusted, and no block happens without a valid allowlist. Failures are recorded, not hidden |
| Did the schema change? | No. Still 13 fields, version 1.0. The generation is inside `decoy_id` |
| Are the ATT&CK weights official? | No. They are our starting values in a config file, and will be tuned with live data |
| What is simulated today? | State exactly which layers use `backend=sim` |
| What is left? | Live containment, multi-host deployment, live traffic, red-team study and packaging |

---

## 15. Sources

- Mirage Mesh Phase II Development & Technical Specification Document, 21 November 2026
- Mirage Mesh Phase II Project Diary, Batch 03
- Cowrie Docker documentation: https://docs.cowrie.org/en/latest/docker/README.html
- Wazuh rules syntax: https://documentation.wazuh.com/current/user-manual/ruleset/ruleset-xml-syntax/rules.html
- Wazuh mailing list on Ubuntu 26.04 support (August 2026): https://groups.google.com/g/wazuh/c/CisUhK010rw
- Wazuh 4.x and 5 differences: https://computingforgeeks.com/install-wazuh-5-ubuntu/
