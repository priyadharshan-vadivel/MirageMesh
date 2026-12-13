#!/usr/bin/env bash
# Read-only acceptance checks on the decoy host. Prints PASS/FAIL per check; exit 1 if any FAIL.
fail=0
ok() { if eval "$2" >/dev/null 2>&1; then echo "PASS $1"; else echo "FAIL $1"; fail=1; fi; }
ok "auditd rule for the honeytoken is loaded"      "auditctl -l | grep -q 'mirage_honeytoken'"
ok "honeytoken file exists and is fake"            "grep -q AKIAIOSFODNN7EXAMPLE /opt/backup/.aws/credentials"
ok "backup-admin exists"                           "id backup-admin"
ok "backup-admin is NOT in sudoers"                "! sudo -l -U backup-admin 2>/dev/null | grep -qE 'may run|NOPASSWD'"
ok "backup-admin not in sudo/admin group"          "! id -nG backup-admin | tr ' ' '\n' | grep -qxE 'sudo|admin|root'"
ok "cowrie service active"                         "systemctl is-active cowrie.service"
ok "cowrie listens on 2222"                        "ss -ltn | grep -q ':2222'"
ok "fake admin active"                             "systemctl is-active mirage-mesh-fake-admin.service"
ok "tailers active (network system data)"          "for k in network system data; do systemctl is-active mirage-mesh-tail@\$k.service; done"
ok "wazuh agent active"                            "systemctl is-active wazuh-agent"
ok "auth.log readable by group adm (mirage)"       "sudo -u mirage test -r /var/log/auth.log"
ok "audit.log readable by mirage"                  "sudo -u mirage test -r /var/log/audit/audit.log"
ok "AR wrapper installed"                          "test -x /var/ossec/active-response/bin/mirage_mesh_handler"
ok "mirage handler importable from the venv"       "/opt/mirage-mesh/venv/bin/python -c 'import mirage_mesh.pipeline.handler'"
if ss -ltn | grep -q ':2200'; then
  ok "HARDENED: sshd 2200 not bound to a wildcard" "! ss -ltn | grep -E '(0\.0\.0\.0|\*|\[::\]):2200'"
  ok "HARDENED: nothing but the redirect answers on 22" "! ss -ltn | grep -E ':22\s'"
  ok "HARDENED: redirect 22->2222 present"         "iptables -t nat -S PREROUTING | grep -q 'REDIRECT --to-ports 2222'"
else
  echo "NOTE pre-hardening: sshd still on 22 (expected until the harden step)"
fi
exit $fail
