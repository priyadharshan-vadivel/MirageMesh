#!/usr/bin/env bash
# LAST step (Q2): real sshd -> management port 2200 on the host-only IP only; Cowrie answers on 22.
# After this, `vagrant ssh`/`vagrant provision` no longer work: use deploy/lab/windows/lab-ssh.ps1.
set -euo pipefail
: "${DECOY_IP:?}"
cat > /etc/ssh/sshd_config.d/10-mirage-mesh.conf <<CONF
Port 2200
ListenAddress ${DECOY_IP}
AllowUsers backup-admin alice
PermitRootLogin no
PasswordAuthentication no
KbdInteractiveAuthentication no
# Lab admin: key only.
Match User alice
    PasswordAuthentication no
    PubkeyAuthentication yes
    AuthenticationMethods publickey
# Decoy account: password only, never a key.
Match User backup-admin
    PasswordAuthentication yes
    PubkeyAuthentication no
    AuthenticationMethods password
CONF
# backup-admin must have no keys and no sudo (re-asserted here, checked by verify-decoy.sh)
rm -rf /home/backup-admin/.ssh
gpasswd -d backup-admin sudo 2>/dev/null || true
sshd -t
systemctl enable --now mirage-mesh-redirect.service
# Deferred, so this provisioner returns before the session it runs in is cut. 24.04 starts sshd from
# ssh.socket, which would ignore Port/ListenAddress, so the socket is disabled.
systemd-run --on-active=8 --unit=mm-ssh-switch /bin/sh -c \
  'systemctl disable --now ssh.socket; systemctl enable ssh.service; systemctl restart ssh.service'
echo "sshd will move to ${DECOY_IP}:2200 in ~8s; port 22 now redirects to Cowrie."
