# Knowledge base (generated; edit kb/knowledge_base.toml, then run scripts/gen_kb_doc.py)

PROVISIONAL (open question Q1).

| Decoy type | Action | Class | Severity | Stage | Techniques |
| --- | --- | --- | --- | --- | --- |
| fake_ssh | ssh_connect | presence | medium | reconnaissance | T1046 |
| fake_ssh | ssh_login_failed | credential_submission | high | credential_access | T1110 |
| fake_ssh | ssh_login_success | auth_success | critical | credential_access | T1078 |
| fake_ssh | ssh_command | command_exec | critical | discovery | T1059 |
| fake_ssh | ssh_file_download | command_exec | critical | delivery | T1105 |
| decoy_account | auth_failure | credential_submission | high | credential_access | T1110 |
| decoy_account | session_opened | auth_success | critical | credential_access | T1078 |
| decoy_account | sudo_invocation | credential_submission | high | privilege_escalation | T1548 |
| fake_login | admin_page_view | presence | medium | reconnaissance | T1595 |
| fake_login | login_attempt | credential_submission | high | exploitation | T1110 |
| honeytoken_file | file_read | honeytoken_read | critical | collection | T1552 |
