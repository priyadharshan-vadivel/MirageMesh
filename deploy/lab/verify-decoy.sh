#!/usr/bin/env bash
# Read-only acceptance checks on the decoy host. Prints PASS/FAIL per check; exit 1 if any FAIL.
fail=0
ok() { if eval "$2" >/dev/null 2>&1; then echo "PASS $1"; else echo "FAIL $1"; fail=1; fi; }
ok "auditd rule for the honeytoken is loaded"      "auditctl -l | grep -q 'mirage_honeytoken'"
ok "honeytoken file exists and is fake"            "grep -q AKIAIOSFODNN7EXAMPLE /opt/backup/.aws/credentials"
ok "backup-admin exists"                           "id backup-admin"
ok "backup-admin is not in sudo/admin/wheel (id -nG)" "! id -nG backup-admin | tr ' ' '\n' | grep -qxE 'sudo|admin|wheel'"
ok "sudo -l -U backup-admin: may not run sudo"     "o=\$(sudo -l -U backup-admin 2>&1); echo \"\$o\" | grep -qi 'not allowed to run sudo' && ! echo \"\$o\" | grep -qiE 'may run|NOPASSWD'"
ok "cowrie service active"                         "systemctl is-active cowrie.service"
ok "cowrie listens on 2222"                        "ss -ltn | grep -q ':2222'"
ok "fake admin active"                             "systemctl is-active mirage-mesh-fake-admin.service"
ok "tailers active (network system data)"          "for k in network system data; do systemctl is-active mirage-mesh-tail@\$k.service; done"
ok "wazuh agent active"                            "systemctl is-active wazuh-agent"
ok "auth.log readable by group adm (mirage)"       "sudo -u mirage test -r /var/log/auth.log"
ok "audit.log readable by mirage"                  "sudo -u mirage test -r /var/log/audit/audit.log"
ok "AR wrapper installed"                          "test -x /var/ossec/active-response/bin/mirage_mesh_handler"
ok "mirage handler importable from the venv"       "/opt/mirage-mesh/venv/bin/python -c 'import mirage_mesh.pipeline.handler'"
ok "backup-admin has no ssh keys"                  "! test -s /home/backup-admin/.ssh/authorized_keys && ! test -s /home/backup-admin/.ssh/authorized_keys2"
ok "backup-admin absent from sudoers files"        "! grep -rqE '^[^#]*backup-admin' /etc/sudoers /etc/sudoers.d"
if ss -ltn | grep -q ':2200'; then
  eff() { sshd -T -C "user=$1,host=lab,addr=192.168.60.1" 2>/dev/null; }
  ok "HARDENED: sshd Port is 2200"                  "eff alice | grep -qix 'port 2200'"
  ok "HARDENED: ListenAddress is one host-only IP"   "[ \$(eff alice | grep -ci '^listenaddress ') -eq 1 ] && eff alice | grep -i '^listenaddress ' | grep -qE ' 192\\.168\\.[0-9]+\\.[0-9]+:2200'"
  ok "HARDENED: no wildcard listener on 2200"        "! ss -ltn | grep -E '(0\\.0\\.0\\.0|\\*|\\[::\\]):2200'"
  ok "HARDENED: nothing but the redirect answers 22" "! ss -ltn | grep -E ':22\\s'"
  ok "HARDENED: AllowUsers is exactly backup-admin + alice" "[ \"\$(eff alice | awk 'tolower(\$1)==\"allowusers\"{print \$2}' | sort | tr '\\n' ' ')\" = 'alice backup-admin ' ]"
  ok "HARDENED: alice is key-only"                   "eff alice | grep -qix 'passwordauthentication no' && eff alice | grep -qix 'authenticationmethods publickey'"
  ok "HARDENED: backup-admin is password-only"       "eff backup-admin | grep -qix 'passwordauthentication yes' && eff backup-admin | grep -qix 'pubkeyauthentication no' && eff backup-admin | grep -qix 'authenticationmethods password'"
  ok "HARDENED: redirect 22->2222 present"           "iptables -t nat -S PREROUTING | grep -q 'REDIRECT --to-ports 2222'"
else
  echo "NOTE pre-hardening: sshd still on 22 (expected until the harden step)"
fi
exit $fail
