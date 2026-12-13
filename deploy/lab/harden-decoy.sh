#!/usr/bin/env bash
# LAST step (Q2): real sshd -> management port 2200 on the host-only IP only; Cowrie answers on 22.
# After this, `vagrant ssh`/`vagrant provision` no longer work: use deploy/lab/windows/lab-ssh.ps1.
set -euo pipefail
: "${DECOY_IP:?}"
cat > /etc/ssh/sshd_config.d/10-mirage-mesh.conf <<CONF
Port 2200
ListenAddress ${DECOY_IP}
PermitRootLogin no
PasswordAuthentication no
KbdInteractiveAuthentication no
# The decoy account (and lookalikes/deploy) are password-reachable on purpose; everyone else is key-only.
Match User backup-admin,backup-admin2,deploy
    PasswordAuthentication yes
CONF
sshd -t
systemctl enable --now mirage-mesh-redirect.service
# Deferred, so this provisioner returns before the session it runs in is cut. 24.04 starts sshd from
# ssh.socket, which would ignore Port/ListenAddress, so the socket is disabled.
systemd-run --on-active=8 --unit=mm-ssh-switch /bin/sh -c \
  'systemctl disable --now ssh.socket; systemctl enable ssh.service; systemctl restart ssh.service'
echo "sshd will move to ${DECOY_IP}:2200 in ~8s; port 22 now redirects to Cowrie."
