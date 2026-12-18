# Native samples

Everything under `*/synthetic/` was written by the authors from each tool's documented log format (Cowrie JSON log,
OpenSSH/PAM/sudo syslog lines, Linux audit records). These files are the inputs of the evaluation harness. Logs captured from the lab hosts in T15 are written to `*/captured/` (below). Addresses use the
RFC 5737 documentation ranges (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24).

`authlog/synthetic/ubuntu2404_forms.log` and `auditd/synthetic/enriched_ubuntu2404.log` (T14) are also
written from the 24.04 line forms the lab will produce ("user NOT in sudoers", the `by user(uid=N)`
PAM suffix, auditd `log_format = ENRICHED` fields after a 0x1d separator). They are checked by tests;
captured lab logs are checked alongside them.

`*/captured/` (T14b) is where `scripts/lab_collect.ps1 -Stage post` writes the redacted logs captured in the lab. The adapter tests in
`tests/adapters/test_captured.py` run on them when present and skip otherwise. Review before committing.
