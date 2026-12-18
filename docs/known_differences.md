# Known differences: this repository's models vs. live Wazuh

Recorded per review instruction (T10). The rule design is NOT changed (no EXTENSION to the rules).

1. **Matched rules (risk R7).** `RuleSet.matches()` returns every rule that fires (e.g. 100200,
   100201 and 100210 for a critical network event). Live Wazuh emits ONE alert per event, from the
   deepest matching rule (here 100210 for critical events). That alert carries 100210's own data,
   which has no `<mitre>` block, so per-layer ATT&CK ids may be absent from critical alerts on the
   dashboard. `RuleSet.deepest()` models this; `tests/consistency/test_kb_rules.py` pins it.
   Whether critical alerts should keep the layer tags is open question Q8 (not decided).
   The paper's harness evaluated each rule separately and would not have shown this.
2. **Regex dialect.** The evaluator translates a subset of Wazuh's OS_Regex (`\.` = any char,
   `^`, `$`, alternation) to Python `re`. Equivalence with real Wazuh is only checked in T14
   (`wazuh-logtest` over every corpus event; risk R11).
3. **Field naming.** Rules refer to `mirage_mesh.*`; live Wazuh JSON-decodes under `data.` and
   the exact path/typing of numbers and arrays in the alert JSON must be confirmed on the installed
   version (T14, R8). The evaluator flattens lists with commas and stringifies scalars. Seen live in T15:
   `source_port` arrives as a string; `AlertPipeline.parse_alert` now converts a decimal-string port back
   to an int at the SIEM boundary (anything else is still rejected; `tests/pipeline/test_ar_boundary.py`).
4. **Active-response message.** The harness builds a stand-in AR message in the shape sketched in
   PLAN 11.6 (`parameters.alert.data.mirage_mesh`); the real shape was confirmed in T15: three real AR messages
   (`tests/fixtures/wazuh/`) pass `tests/pipeline/test_ar_contract.py`.
5. **Rule levels** (8 / 10 / 13) are set by the authors (Q10).
6. **Auth-log whole-name matching** is stricter than the plan's `\b<account>\b`: it compares the
   captured user name for equality, so `backup-admin-2` and `dev-backup-admin` (which `\b` would
   match because `-` is a non-word character) are also rejected.

## Schema layout (Q5, changed)

0. **`schema_version` placement.** The earlier choice (inside `mirage_mesh`, as the 13th field) was changed to match the
   paper's Listing 1: `{"mirage_mesh": {...12 fields...}, "schema_version": "1.0"}`. The emitter, JSON Schema,
   `DecoyAlertEvent.to_envelope()`, the AR stand-in (`data.schema_version`) and the golden Listing 1 test follow it.
   The reader still accepts the old inside layout and normalises it, so existing logs stay readable. No Wazuh rule
   references `schema_version`, so no rule field path changed (live path would be `data.schema_version`).

## Lab (T14) additions

7. **Ubuntu 24.04 instead of the paper's 26.04.** Wazuh's documented supported-OS list reaches 24.04
   (26.04 was not listed in the pages read); the box is `bento/ubuntu-24.04` 202510.26.0. Both lab VMs.
8. **Virtualisation.** VirtualBox on a WSL2/Windows hypervisor, not the paper's environment. Every lab timing
   is labelled "VirtualBox on WSL2 hypervisor". E9 is an EXTENSION and is never compared with Table VII.
9. **`ssh_file_download` cannot fire live in this lab.** Cowrie v3.1.11 `wget` refuses private (RFC 1918) and
   other non-global destinations: `communication_allowed()` -> `resolve_allowed()` -> hard-coded `BLOCKED_IPS`
   (10/8, 172.16/12, 192.168/16, ...), no config key permits them (verbatim from `src/cowrie/core/network.py`,
   tag v3.1.11). With the lab isolated, the payload server on the host-only IP is unreachable for `wget`;
   Cowrie then prints "unable to resolve host address" and logs no file-download event. `scripts/lab_attack.py`
   still sends the command and records the outcome; T15 counted the 6 corpus observations of that action
   as the live-lab delivery gap. **Measured (T15): live kill-chain coverage is 6/7
   (no delivery stage) while the harness covers 7/7.** Proposal for an upload mapping: docs/proposals/delivery_upload.md. Cowrie's block list is left unchanged (third-party code).
10. **System decoy is reached on the management port.** After hardening, real sshd listens only on
    `<decoy ip>:2200` and port 22 is redirected to Cowrie. The decoy account `backup-admin` (password login,
    no sudo) is therefore attacked on 2200, next to the key-only admin user. The whole network is host-only, so
    "reachable only from the host-only admin interface" still holds; the decoy account shares that surface.
11. **Handler runs on the agent.** `location local`: the handler and a lab wrapper
    (`deploy/lab/ar/mirage_mesh_handler`) live on the decoy host. The wrapper hard-codes the venv python and the
    config path because execd's environment is not documented in the pages read, and the console notifier is
    off (`notify.backends = ["file"]`) because the handler's stdout is execd's pipe.
12. **Honeytoken mode 0644** so the unprivileged decoy account can read it (reading it is the signal). The
    corpus audit sample (written from the documented format) shows 0600; real audit records come from the lab in T15.
    **Decision (T14a): ACCEPTED, matches Q2.** Hardening binds sshd to the host-only IP only; `AllowUsers backup-admin alice`;
    `alice` is key-only (`AuthenticationMethods publickey`); `backup-admin` is password-only (`PubkeyAuthentication no`,
    no `.ssh`, not in sudoers). The Vagrant `vagrant` user can no longer log in to the decoy after hardening;
    `lab-ssh.ps1 decoy` uses `alice` and the lab key.
    *T14b correction:* I earlier wrote that users outside `AllowUsers` would produce no "Failed password" lines. OpenSSH
    source (auth.c / auth2.c, master) says otherwise: a denied user gets `User X from H not allowed because not listed
    in AllowUsers`, and a password attempt then still logs `Failed password for invalid user X from IP port N ssh2`
    (the user is treated as invalid); nonexistent users get `Invalid user X from IP port N` first. So the live
    lookalike/other-user steps do exercise the adapter's "Failed password" path. Whether Ubuntu 24.04's sshd build
    behaves identically was checked on real Ubuntu 24.04 logs captured in T15 (`tests/adapters/test_captured.py`).
13. **Verified in the first lab run (T15)** (see docs/lab_setup.md "Facts and their status"): the logtest request
    JSON layout (probe `"error": 0`), active response firing on the shared `rules_group`, the manager running with the
    added `<ossec_config>` block, and AR input arriving on stdin (the handler does not use execd environment variables).

## Log-format status (T14b: system adapter vs Ubuntu 24.04)

Fixtures in `corpora/samples/authlog/reference/` (`formats_*`, `pam_uid_suffix`, `sudo_denial`, `sshd_denied_users`)
are written from the documented formats; `tests/adapters/test_system_formats.py` pins the behaviour, and
`tests/adapters/test_captured.py` checks the adapters on real Ubuntu 24.04 logs captured in T15. Status per format:

| Format | Source | Status |
|---|---|---|
| `Failed password for [invalid user ]U from IP port N ssh2` | OpenSSH `auth.c auth_log()` (verbatim, master) | confirmed from source |
| `User U from H not allowed because not listed in AllowUsers` | OpenSSH `auth.c allowed_user()` (verbatim) | confirmed from source; no event by design |
| `Invalid user U from IP port N` | OpenSSH `auth.c getpwnamallow()` (verbatim) | confirmed from source; no event by design |
| sudo denial `U : user NOT in sudoers ; TTY=.. ; PWD=.. ; USER=.. ; COMMAND=..` | sudo `logging.c` + `lib/eventlog/eventlog.c` (verbatim); syslog wraps it as `%8s : %s` | confirmed from source (left padding for names under 8 chars is handled by the whitespace in the pattern) |
| `pam_unix(sudo:auth): authentication failure; ...`, `pam_unix(sshd:auth): ...`, `pam_unix(*:session): session opened for user U(uid=N) by ...` | PAM | checked on real logs captured in T15 (adapter gives no event for the two `:auth` forms by design) |
| Exactly one event per sudo attempt | sudo source: `log_denial()` writes one syslog line for a non-sudoer | confirmed from source; PAM auth lines never match, so never two events |
| `N incorrect password attempts ; ... COMMAND=` line shape | sudo source says it is *not* written to syslog for a denied command | checked on real logs captured in T15 (if it appears it still gives one event) |
| Timestamp style in `/var/log/auth.log` on Ubuntu 24.04 | Debian sid `rsyslog.conf` sets no `$ActionFileDefaultTemplate` (verbatim); rsyslog docs call `RSYSLOG_FileFormat` "high-precision timestamps" (summary). The Ubuntu noble packaging page could not be fetched (HTTP 421) | checked on real logs captured in T15. The adapter accepts both the classic `Dec 13 19:00:00` and RFC 3339 (`2026-12-13T19:00:00.123456+05:30`) styles and the tests prove both give identical events |
| `sudo -l -U backup-admin` wording "is not allowed to run sudo" | `verify-decoy.sh` | verified in T15 (`verify-decoy.sh` 24/24 PASS) |
| auditd `log_format = ENRICHED` appends upper-case fields after 0x1d | auditd | checked on the real audit log captured in T15 (`tests/adapters/test_captured.py`) |
