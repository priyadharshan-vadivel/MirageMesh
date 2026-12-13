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
   version (T14, R8). The evaluator flattens lists with commas and stringifies scalars.
4. **Active-response message.** The harness builds a stand-in AR message in the shape sketched in
   PLAN 11.6 (`parameters.alert.data.mirage_mesh`); real shape is confirmed in T14.
5. **Rule levels** (8 / 10 / 13) are placeholders (Q10).
6. **Auth-log whole-name matching** is stricter than the plan's `\b<account>\b`: it compares the
   captured user name for equality, so `backup-admin-2` and `dev-backup-admin` (which `\b` would
   match because `-` is a non-word character) are also rejected.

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
   still sends the command and records the outcome; T15 must count the 6 corpus observations of that action
   as a live-lab gap, not as a detection failure. **Accepted (T14a): live kill-chain coverage is expected to be 6/7
   (no delivery stage) while the harness covers 7/7.** Proposal for an upload mapping: docs/proposals/delivery_upload.md. Patching Cowrie's block list was NOT done (third-party code).
10. **System decoy is reached on the management port.** After hardening, real sshd listens only on
    `<decoy ip>:2200` and port 22 is redirected to Cowrie. The decoy account `backup-admin` (password login,
    no sudo) is therefore attacked on 2200, next to the key-only admin user. The whole network is host-only, so
    "reachable only from the host-only admin interface" still holds; the decoy account shares that surface.
11. **Handler runs on the agent.** `location local`: the handler and a lab wrapper
    (`deploy/lab/ar/mirage_mesh_handler`) live on the decoy host. The wrapper hard-codes the venv python and the
    config path because execd's environment is not documented in the pages read, and the console notifier is
    off (`notify.backends = ["file"]`) because the handler's stdout is execd's pipe.
12. **Honeytoken mode 0644** so the unprivileged decoy account can read it (reading it is the signal). The
    corpus synthetic audit sample shows 0600; real audit records come from the lab in T15.
    **Decision (T14a): ACCEPTED, matches Q2.** Hardening binds sshd to the host-only IP only; `AllowUsers backup-admin alice`;
    `alice` is key-only (`AuthenticationMethods publickey`); `backup-admin` is password-only (`PubkeyAuthentication no`,
    no `.ssh`, not in sudoers). Consequence for the live benign traffic: users outside `AllowUsers` (`deploy`,
    `backup-admin2`, nonexistent lookalikes) are refused by sshd with "not allowed"/"Invalid user" lines, **not**
    "Failed password for ..." lines, so the live `failed_other` / `lookalike` benign steps are weaker tests of the
    adapter than the synthetic corpus lines are. T15 reports them as such. (Adding the benign accounts to AllowUsers
    would restore the lines; not done, per the review decision.) The Vagrant `vagrant` user can no longer log in to
    the decoy after hardening; `lab-ssh.ps1 decoy` uses `alice` and the lab key.
13. **Unverified until the first lab run** (see docs/lab_setup.md "Facts and their status"): the logtest request
    JSON layout, whether execd passes environment variables, rule-group partial matching for `rules_group`,
    and a second `<ossec_config>` root in ossec.conf.
