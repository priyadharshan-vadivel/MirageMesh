> **Informational only. Nothing from V1 was adopted; the paper governs.**
> Decision (2026-12-13): the research paper and `docs/PLAN.md` are the only source of truth. The V1 clone is no
> longer used. The Q5 layout was changed to match the paper's Listing 1 on the paper's authority, not V1's.
> The recommendations below (adopt / ask / single-VM) are withdrawn and none will be implemented.

# V1 comparison (read-only reference)

Reference: <https://github.com/priyadharshan-vadivel/Mirage-Mesh-cyber-deception-V1>, HEAD `f9f2078`
("scale attack corpus to 171 observations, benign to 1050"), cloned outside this repo (`~/ref/mirage-mesh-v1`).
Nothing in V1 was modified. Nothing in this repo's KB, rules or schema was changed because of it.

**Rule of precedence:** V1 is an older proof of concept (README: "not the production system", 83 tests where
the paper reports 109, and it cites a different base paper: Zhang & Thing 2021). Where V1 and the paper
(`docs/PLAN.md`) disagree, the paper wins. V1 is evidence, not authority. Every CONTRADICTS below is a
proposal for you to decide, not a change.

Citations are `V1 path:line` as read at `f9f2078`.

---

## a) File map

| V1 | Ours | Notes |
|---|---|---|
| `decoys/network_ssh/cowrie_adapter.py` | `src/mirage_mesh/adapters/` network adapter | V1 hard-codes its action table in the adapter; ours keeps action names only in the KB (AST-enforced). |
| `decoys/network_ssh/setup.sh` | `deploy/lab/provision-decoy.sh`, `harden-decoy.sh`, `deploy/cowrie/` | V1: Cowrie from HEAD, `ports-prepare`/`ports-finalize`. Ours: Cowrie pinned v3.1.11, one hardening script, verify checks. |
| `decoys/system_account/account_watch.py` | system adapter (auth.log) | See b) sudo/session. |
| `decoys/system_account/setup.sh` | `provision-decoy.sh` (decoy account) | V1: nologin shell, locked password (so no real login can succeed). Ours: password login allowed, not in sudoers (Q2). |
| `decoys/software_login/app.py` (Flask dev server) | `src/mirage_mesh/decoys/fake_admin/{app,wsgi}.py` (gunicorn) | |
| `decoys/data_honeytoken/honeytoken_watch.py` | data adapter (auditd) | V1 regexes one SYSCALL line at a time. Ours groups records by serial and checks the PATH. |
| `decoys/data_honeytoken/setup.sh` | `deploy/auditd/mirage-mesh.rules`, `deploy/honeytoken/generate.py` | V1 rule `-w <path> -p rwa -k mirage_honeytoken` (setup.sh:37). Ours `-p r`. |
| `common/mirage_common/schema.py` | `src/mirage_mesh/schema/{event,vocab}.py` + JSON schema | See Q5. |
| `common/mirage_common/emitter.py` | `src/mirage_mesh/emitter.py` | V1: one file per decoy type (`fake_ssh.jsonl`, `decoy_account.jsonl`, `fake_login.jsonl`, `honeytoken_file.jsonl`), fsync. Ours: `<decoy_id>.jsonl`, fsync. |
| `common/mirage_common/tail.py` | `src/mirage_mesh/adapters/tail.py` | V1 handles rotation/truncation, no offset persistence. Ours persists offsets and holds back partial lines. |
| `common/mirage_common/config.py`, `config/mirage_mesh.yml` | `src/mirage_mesh/config.py`, `config/mirage_mesh.example.toml` | YAML vs stdlib TOML. |
| `visibility/rules/mirage_mesh_rules.xml` | `deploy/wazuh/rules/mirage_mesh_rules.xml` | See Q10. |
| `visibility/decoders/README.md` | (none) | Both rely on the built-in JSON decoder; no custom decoder. |
| `visibility/active-response/{mirage-orchestrate.sh,ossec-active-response.conf}` | `deploy/wazuh/ar/mirage_mesh_handler`, `deploy/lab/ar/…`, `deploy/lab/wazuh/manager-ossec-additions.xml` | |
| `visibility/agent/ossec-localfile.conf` | `deploy/lab/wazuh/agent-localfile.xml` | Both: explicit per-file `localfile`, no wildcard. |
| `visibility/dashboard/*.ndjson` | (none) | Dashboard not in our scope. |
| `orchestration/{handler,pipeline,notifier}.py` | `src/mirage_mesh/pipeline/{handler,pipeline,formatter,log,notifiers/}` | |
| `scripts/setup_all.sh` | `Vagrantfile` + `deploy/lab/provision-*.sh` | |
| `scripts/verify_live.sh` | `deploy/lab/verify-decoy.sh`, `scripts/lab_contract.py`, `lab_collect.ps1` | |
| `scripts/simulate_attack.sh` | `scripts/lab_attack.py` | V1 runs on the VM itself; ours attacks from the Windows host over the host-only net. |
| `docs/SETUP.md` | `docs/DEPLOY.md`, `docs/lab_setup.md` | See c). |
| `RISKS.md` | `docs/known_differences.md` | |

---

## b) Evidence for our open questions

### Q1: action names and native triggers

| Layer | V1 (action ← native trigger, stage, technique, severity) | Verdict vs our KB |
|---|---|---|
| Network | `cowrie_adapter.py:37-44`: `ssh_connect` ← `cowrie.session.connect` (reconnaissance, T1046, medium); `ssh_login_failed` ← `cowrie.login.failed` (credential_access, T1110, high); `ssh_login_success` ← `cowrie.login.success` (T1078, critical); `ssh_command` ← `cowrie.command.input` (discovery, T1059, critical) | **CONFIRMS** our four network names, stages, techniques and severities. |
| Network | `ssh_file_download` ← `cowrie.session.file_download` (delivery, T1105, **high**) | Name/stage/technique **CONFIRM**. Severity **CONTRADICTS**: ours is `critical` (Table III `command_exec`). |
| Network | `ssh_file_upload` ← `cowrie.session.file_upload` (delivery, T1105, high) | **ADDS TO**: a mapping we lack. Supports `docs/proposals/delivery_upload.md` (the live-run workaround for the Cowrie download gap). |
| System | `account_watch.py:40-55`: `login_success` ("accepted "), `login_failed` ("failed password" or "authentication failure"), `session_opened`, `sudo_invocation`, `su_attempt`, `account_reference` (catch-all) | `session_opened`, `sudo_invocation` **CONFIRM** our names. `login_failed` vs our `auth_failure`: **CONTRADICTS** on name (ours is PLAN-inferred, paper unconfirmed). `login_success`, `su_attempt`, `account_reference`: **ADD TO** (we have no equivalents). |
| Software | `app.py:70-97`: `login_attempt` (POST, exploitation, T1110, high), `admin_page_view` (GET, reconnaissance, T1595, medium) | **CONFIRMS** ours. V1 also logs `password_len` and `user_agent` in details; ours logs neither (see c). |
| Data | `honeytoken_watch.py:44-68`: `file_read` (collection, T1552), severity `critical` if `success=yes` else `high` | Stage/technique **CONFIRM**. Severity **CONTRADICTS** Table III (`honeytoken_read` is always critical). Action name `file_read` vs ours `honeytoken_read`: V1 differs. |

Overall: V1 independently converges on the same shape, which is weak support for our 11-action draft, but V1 is a PoC
by different authors and not a source for Q1. The two real discrepancies (system failed-auth name, file_download
severity) stay provisional until the paper's authors answer.

### Q5: where `schema_version` sits

- V1 `schema.py:128-129`: `to_event_dict` pops `schema_version` from the payload and returns
  `{"schema_version": ..., "mirage_mesh": payload}`, so it sits **OUTSIDE** `mirage_mesh`.
- **CONTRADICTS** our Q5 choice (inside, as the 13th field) and **matches** the paper's Listing 1 as we read it.
- V1's dataclass still counts it as one of 13 fields (`schema.py:72`), and `from_mirage_block` ignores unknown keys (`:136-143`).
- Our `from_envelope` already accepts both layouts, so nothing breaks either way. The only open point is which layout
  the emitter writes. **Your decision; proposal below.**

### Q10: rule levels for 100200-100210

| Rule | V1 (`mirage_mesh_rules.xml`) | Ours (`deploy/wazuh/rules/…:9-62`) |
|---|---|---|
| 100200 base | line 26, level 12 | level 8 |
| 100201-100204 | lines 34/42/50/58, level 12 each | level 10 each |
| 100210 critical | line 67, level 14, `if_sid 100200`, severity `^critical$`, no `<mitre>` | level 13, `if_sid 100201,100202,100203,100204` |

- **ADDS TO**: V1's 12/12/14 is another placeholder set, not a paper source. It neither confirms nor refutes ours.
  Neither is derivable from the paper. Q10 stays open.
- MITRE lists per layer (network T1046/T1059/T1078/T1105/T1110; system T1078/T1110/T1548; software T1110/T1595;
  data T1552) **CONFIRM** ours.
- V1 uses a flat structure: 100210 is a sibling of 100201-04 (both `if_sid 100200`). Ours nests 100210 under the
  layer rules. This matters for R7 (does a critical event raise one alert or two): **ADDS TO** the logtest question.
  We still decide after the logtest result (Q8), as agreed.

### Does V1 have 100200 and 100210?

Yes to both: **CONFIRMS** that the paper's base-rule and escalation-rule design is implementable on Wazuh's built-in
JSON decoder. V1's comment block (`:14-18`, `:126-130`) records that a child rule does not inherit the base rule's
`<group>`, which **CONFIRMS** why our AR is keyed on a group shared by all rules.

### sudo, session and auditd lines

- **sudo/session (`account_watch.py:40-66`)**: substring matching on a lowercased line (`"sudo:" in low`, `"accepted "`)
  plus `\bbackup-admin\b`. Weaknesses vs ours:
  - `pam_unix(sudo:session): session opened for user root by backup-admin(...)` contains `sudo:`, so it can be
    misclassified.
  - A failed attempt can emit both a PAM "authentication failure" and an sshd "Failed password" line; V1 counts both.
  - `\b` also matches `backup-admin-2`.
  - The catch-all `account_reference` is noisy.
  - Ours: exact-name matching, one event per sudo attempt (T14b, sudo source), both timestamp styles, PAM uid suffix.
  **Verdict: CONFIRMS** the need; ours is stricter. Nothing to adopt except the `su_attempt` idea (see c).
- **auditd (`honeytoken_watch.py:44-68`)**: regex per SYSCALL line, no grouping by serial, no PATH check. Ours groups
  records by serial and checks the watched path. **Ours is stronger.**
- Watch rule: V1 `-p rwa`, ours `-p r`. V1 will fire on writes/attribute changes by our own provisioning. Ours is the
  tighter reading of "honeytoken read" (Table III).

### Active-response message handling

- `handler.py:34-60` reads `msg["parameters"]["alert"]` (falling back to `msg`), then finds `mirage_mesh` under
  `data` or at top level; `:91-112` always returns 0 and drops invalid input. **CONFIRMS** our PLAN 11.6 stand-in and
  the shape `AlertPipeline` expects. Still **UNVERIFIED** against a real Wazuh 4.14 message (T15 captures one).
- `mirage-orchestrate.sh:110-117` exports `MIRAGE_MESH_CONFIG` explicitly because Wazuh runs AR with a minimal
  environment. **CONFIRMS** our hard-coded venv/config paths in `mirage_mesh_handler`.
- `ossec-active-response.conf:136-146`: `timeout_allowed no`, `location local`, `rules_group mirage_mesh`. Same shape
  as ours. In V1 manager and agent are one host, so `location local` is trivially correct. In our two-VM lab it
  must be proven (R-checks in T15).
- V1 does not run a KB validation step in its pipeline (ours does, per Algorithm 2). Paper wins.

---

## V1 vs paper: list of differences (paper wins in every row)

1. Different base paper (Zhang & Thing 2021). Different authors.
2. 83 tests (README) / "96 passed" (SETUP.md:100) vs the paper's 109. V1's own docs disagree with each other.
3. Wazuh 4.9 all-in-one on Ubuntu 22.04; paper: Ubuntu 26.04 (we use 24.04, Wazuh 4.14.11).
4. `schema_version` outside `mirage_mesh` (matches the paper; differs from our Q5).
5. 14-stage kill-chain vocabulary (`schema.py:30-35`) vs the paper's 7 observable stages.
6. Rule levels 12/12/14 (placeholder; ours 8/10/13 also placeholder).
7. `file_download` severity high; honeytoken severity high/critical by `success`; paper Table III says critical.
8. Per-decoy-type log files; the paper/ours use per-decoy-id files.
9. Second-precision `Z` timestamps (ours follow the schema's pattern).
10. YAML config (non-stdlib), Flask dev server, Cowrie unpinned from HEAD.
11. README table lists T1040/T1069/T1213 that V1's code never emits.
12. No KB validation in the pipeline; no Table II conformance test against a JSON schema.

---

## c) Things V1 handles that we don't

| # | V1 feature | Where | Recommendation |
|---|---|---|---|
| 1 | `ossec.conf` backup (`ossec.conf.mirage.bak`) before editing, idempotence by grepping for `mirage-orchestrate` | `setup_all.sh` | **Adopt.** Our provision script appends a second root block with no backup. Cheap, and gives a real rollback. |
| 2 | `--dry-run` for the whole bring-up | `setup_all.sh` | **Ignore.** Vagrant is the unit of work; the snapshot is our rollback. |
| 3 | Pre-flight (root, python3, venv, RAM, disk, `/var/ossec`) | `setup_all.sh` | **Ignore.** `lab-preflight.ps1` covers host-side checks. |
| 4 | Two-step SSH handoff with a typed `yes` and a "verify a second session first" step | `network_ssh/setup.sh` | **Ignore for scripts, adopt for docs.** Ours is a one-shot hardening on a disposable VM with a verified rollback via snapshot. Reuse the *wording* in `docs/DEPLOY.md` troubleshooting (lockout recovery: restore snapshot, or console edit). |
| 5 | Lockout recovery via hypervisor console (restore `Port 22`, drop the redirect) | `SETUP.md:238-241` | **Adopt** as a troubleshooting entry, with OUR commands (`vagrant snapshot restore`, VirtualBox console, port 2200). |
| 6 | Per-hop `*** MISSING ***` evidence in `verify_live.sh` (raw → jsonl → rule → AR → log) | `verify_live.sh` | **Adopt the idea** in `verify-decoy.sh`/`lab_contract.py`: print an explicit MISSING marker per hop. Small, no methodology impact. |
| 7 | Troubleshooting: "JSONL written but rule didn't fire", "rule fired but AR didn't", "auditd rule not loaded / immutable mode needs reboot", "only `ssh_connect` appears without sshpass" | `SETUP.md:243-269` | **Adopt** in DEPLOY troubleshooting, rewritten for our paths and the two-VM layout. |
| 8 | Rollback/uninstall list | `SETUP.md:273-306` | **Ignore** the manual list (snapshots replace it). Keep one line for "undo hardening". |
| 9 | `su_attempt`, `login_success` system actions | `account_watch.py` | **Ask.** Needs KB entries and paper backing. Do not add. |
| 10 | `ssh_file_upload` mapping | `cowrie_adapter.py:44` | **Ask.** Part of `delivery_upload.md`. Undecided EXTENSION. |
| 11 | Software decoy logs `password_len` and `user_agent` | `app.py:70-97` | **Ask.** `password_len` is a (weak) password-derived value; our rule 5 says never store passwords. I recommend **ignore** `password_len`, and treat `user_agent` as an EXTENSION candidate. |
| 12 | `Group mirage` + setgid log dir so services can share logs | `setup_all.sh` | **Ignore.** Our log dir/permissions are already tested (`test_deploy_static`, umask 022 wrapper). |
| 13 | Dashboard (ndjson, builder) | `visibility/dashboard/` | **Ignore.** Out of scope. |
| 14 | Wazuh/MITRE/setup consistency tests | `tests/test_wazuh_config_consistency.py` etc. | **Ignore.** Ours already has equivalents (rule evaluator, `test_deploy_static`, consistency tests). |

---

## Proposals (contradictions; nothing changed)

1. **Q5.** Reconsider moving `schema_version` outside `mirage_mesh` to match the paper's Listing 1 and V1. Cost: the
   JSON schema, the emitter, and the "13 fields" count in tests. The reader already accepts both. Q5 was your
   decision; no action unless you reopen it.
2. **file_download severity.** V1 says high, ours critical. Table III supports ours. Leave unchanged.
3. **Honeytoken severity.** V1 conditions on `success`. Table III does not. Leave unchanged.
4. **`auth_failure` vs `login_failed`.** Ours is inferred; V1 is another guess. Stays provisional (Q1).
5. **Rule levels / 100210 structure.** V1's flat structure is an alternative reading. Decide with the R7 logtest (Q8).

---

## V1's deployment path and a single-VM option

**V1 path:** one Ubuntu 22.04 VM (4 GB / 2 vCPU), Wazuh 4.9 all-in-one (`wazuh-install.sh -a`), clone repo,
venv + tests, `setup_all.sh --dry-run`, `setup_all.sh`, manual `ports-prepare` → verify `:2200` → `ports-finalize`,
`verify_live.sh`. Rollback is a hypervisor snapshot taken first.

**Recommendation: yes, a "single-VM, low-RAM" option is a sensible *extra* in `docs/DEPLOY.md`, clearly labelled
EXTENSION and not the reproduction path.** Reasons and costs:

- Fits machines with ≈ 6-8 GB free RAM (one 4 GB VM instead of 2 + 2 GiB profile figures in our lab).
  Note the Wazuh all-in-one indexer is itself the heavy part, so the saving is smaller than it looks; a
  manager-only install on the same VM (our `manager` profile) is lighter and avoids the indexer entirely.
- What it loses compared with our two-VM lab:
  1. **Isolation (Q12).** Wazuh and the honeypot share a host an attacker may compromise.
  2. **Faithful AR path.** Manager and agent are one host, so `location local` is trivially satisfied; the
     manager→agent→handler hop is never exercised.
  3. **Network realism.** No separate management plane; port-22 handoff is risky on the only VM.
  4. **Clean snapshots/NAT isolation.** Our host-only network and "unplug NAT after provisioning" depend on the
     two-VM design.
  5. **Evidence quality.** Results would not be comparable to the lab runs used for E9.
- What it keeps: all four decoys, the rules, handler, harness, and the Python reproduction (Part A).
- Needs new work (not just docs): a `Vagrantfile` profile (`MM_PROFILE=single`), a combined provision script, and
  its own verify checks. Not trivial to keep consistent with `test_deploy_static`.

**Not added.** I will only add it to `docs/DEPLOY.md` if you approve.

## Reuse in the next `docs/DEPLOY.md` update

Reuse the wording (not the commands) of V1 `SETUP.md`: the "two things that bite people" callout (`:8-13`), the
verify-before-handoff warning (`:146-170`), lockout recovery (`:238-241`), the four "no event / rule didn't fire / AR
didn't run" symptom entries (`:243-269`), and the "undo" shape (`:273-306`). Every command must be replaced with our
scripts (`vagrant snapshot restore`, `lab-ssh.ps1`, port 2200, our paths). Never copy V1 commands as-is.
