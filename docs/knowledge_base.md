# Knowledge base (generated; edit kb/knowledge_base.toml, then run scripts/gen_kb_doc.py)

PROVISIONAL (open question Q1).

| Decoy type | Action | Native trigger | Class | Severity | Stage | Techniques |
| --- | --- | --- | --- | --- | --- | --- |
| fake_ssh | ssh_connect | cowrie.session.connect | presence | medium | reconnaissance | T1046 |
| fake_ssh | ssh_login_failed | cowrie.login.failed | credential_submission | high | credential_access | T1110 |
| fake_ssh | ssh_login_success | cowrie.login.success | auth_success | critical | credential_access | T1078 |
| fake_ssh | ssh_command | cowrie.command.input | command_exec | critical | discovery | T1059 |
| fake_ssh | ssh_file_download | cowrie.session.file_download | command_exec | critical | delivery | T1105 |
| decoy_account | auth_failure | sshd.failed_password | credential_submission | high | credential_access | T1110 |
| decoy_account | session_opened | pam.session_opened | auth_success | critical | credential_access | T1078 |
| decoy_account | sudo_invocation | sudo.command | credential_submission | high | privilege_escalation | T1548 |
| fake_login | admin_page_view | GET /admin | presence | medium | reconnaissance | T1595 |
| fake_login | login_attempt | POST /admin | credential_submission | high | exploitation | T1110 |
| honeytoken_file | file_read | auditd.watch_hit | honeytoken_read | critical | collection | T1552 |
