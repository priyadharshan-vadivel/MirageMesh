# Development notes - Mirage Mesh RI

Source of truth: `docs/PLAN.md` (approved plan). Paper PDF is not in the repo (`docs/paper/` absent).

## Architecture (10 lines)
1. Four decoys on one Linux host: network (Cowrie), system (decoy account), software (Flask fake admin), data (honeytoken + auditd).
2. Each decoy has a thin adapter (decoy-specific) that parses its native log/request.
3. Adapters call the shared `normalize()` (Algorithm 1): parse -> filter by KB domain -> KB lookup -> context -> validate.
4. The knowledge base (`kb/knowledge_base.toml`, M_d) maps action -> (severity, kill-chain stage, ATT&CK techniques).
5. Output is one `DecoyAlertEvent` (13 fields, Table II), wrapped as `{"mirage_mesh": {...}}`.
6. The emitter appends one compact JSON line per event to the per-decoy log and fsyncs.
7. Wazuh rules 100200 (base), 100201-100204 (per layer), 100210 (critical) match normalised fields.
8. Wazuh active response pipes the alert JSON to `handler.py`.
9. `AlertPipeline` (Algorithm 2): validate (fail closed) -> format -> log -> notify (errors isolated).
10. Evaluation harness runs production code end to end and computes LC, KC, ID, NL, FPR, DEM (Eqs. 1-6).

## Working rules
1. Tasks strictly in order T01..T15; one task = one git commit; done only when listed tests pass, ruff + mypy clean, acceptance met.
2. Do not change the paper's methodology (Alg. 1, Alg. 2, Table II schema, Table III severities, rule IDs, Eqs. 1-6). If something looks wrong, stop and tell the user. Anything beyond the paper is labelled `EXTENSION` in code comments and docs.
3. Shared tier (schema, kb, emitter, pipeline) = stdlib only. Flask/gunicorn only for the software decoy. pytest, hypothesis, ruff, mypy, jsonschema are dev-only. Add nothing else without asking.
4. Never branch on decoy layer/type in normalize(), emitter or pipeline (enforced by an AST test).
5. Security: fake admin never stores/logs passwords, never trusts X-Forwarded-For; honeytoken creds obviously fake; handler input never reaches a shell/eval; fail closed.
6. Never claim a result is reproduced until the harness has run; show measured numbers beside the paper's.
7. No VMs, system services, or touching /etc, /var, /opt. Everything up to T13 runs in the plain venv (`.venv`) with samples under `corpora/samples/`.

## Decisions on open questions
Q1 11-action KB (approved by the authors) · Q4 "low" valid in schema, metrics.ID raises on it · Q5 schema_version OUTSIDE `mirage_mesh` as in Listing 1 (changed from inside; inside still accepted as input) · Q7 schema accepts T#### and T####.###, KB uses base IDs only · Lab approved (Vagrant+VirtualBox, Ubuntu 24.04, Q2/Q12 decided); Q8 decided after logtest; do NOT start T15 or run `vagrant up` myself.

## Stop points
After T05: report to user. After confirmation do T06-T13, then stop and show the reproduction report.

## Task status
- [x] T01 scaffold
- [x] T02 vocab + DecoyAlertEvent
- [x] T03 knowledge base + loader
- [x] T04 emitter
- [x] T05 normalize() (Alg. 1)
- [x] T05a review fixes
- [x] T06 network adapter
- [x] T07 system adapter
- [x] T08 software decoy
- [x] T09 data adapter
- [x] T10 rules + evaluator + consistency
- [x] T11 handler + pipeline
- [x] T12 corpora
- [x] T13 harness + report + T13a latency alignment (reviewed; decisions Q1/Q2/Q8/Q12 recorded)
- [x] T14 scripts+configs written (Vagrantfile, deploy/lab, tailers, lab_attack/lab_contract); run in T15 per docs/lab_setup.md
- [x] T14a pre-run fixes (AllowUsers hardening + verify checks, lab_collect.ps1, troubleshooting, 6/7 live-coverage note, docs/proposals/delivery_upload.md = optional EXTENSION)
- [x] T14b auth.log realism (formats verified against OpenSSH/sudo source, both timestamp styles, one event per sudo attempt), verify-decoy sudo checks, lab_collect captures to corpora/samples/*/captured/
- [x] T15 (live run + E9 completed on isolated VirtualBox lab; docs/data/lab_contract.json, 3 AR fixtures, and docs/reproduction.md Section 8 recorded; follow-ups: `source_port` boundary fix and template packaging done, Q8 = ATT&CK tags on rule 100210)

## Notes
- T13b done: fsync diagnostic (scripts/fsync_probe.py, docs/data/). Canonical repo = WSL2 ~/mirage-mesh (ext4); the Windows folder is a mirror. Benchmarks must run on WSL ext4 (paper-matching: Ubuntu 26.04, kernel 6.6.87.2, CPython 3.14.4).
- Python 3.12 used instead of paper's 3.14 (see docs/environment.md). Run tools via `.venv/Scripts/python -m ...`.
