# Knowledge base (generated; edit kb/knowledge_base.toml, then run scripts/gen_kb_doc.py)

PROVISIONAL (open question Q1).

| Decoy type | Action | Severity | Stage | Techniques |
| --- | --- | --- | --- | --- |
| fake_ssh | ssh_connect | medium | reconnaissance | T1046 |
| fake_ssh | ssh_login_failed | high | credential_access | T1110 |
| fake_ssh | ssh_login_success | critical | credential_access | T1078 |
| fake_ssh | ssh_command | critical | discovery | T1059 |
| fake_ssh | ssh_file_download | critical | delivery | T1105 |
| decoy_account | auth_failure | high | credential_access | T1110 |
| decoy_account | session_opened | critical | credential_access | T1078 |
| decoy_account | sudo_invocation | high | privilege_escalation | T1548 |
| fake_login | admin_page_view | medium | reconnaissance | T1595 |
| fake_login | login_attempt | high | exploitation | T1110 |
| honeytoken_file | file_read | critical | collection | T1552 |
