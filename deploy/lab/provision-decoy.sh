#!/usr/bin/env bash
# Decoy host provisioning (T14). Runs while NAT is still up. Does NOT move sshd: see harden-decoy.sh.
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
: "${WAZUH_VERSION:?}" "${COWRIE_TAG:?}" "${DECOY_IP:?}" "${WAZUH_IP:?}"
U=/tmp/mirage-upload
LAB_PW='Mirage-Lab-Not-A-Secret-1'   # decoy-account password: lab-only, intentionally weak, documented

apt-get update -y
apt-get install -y python3 python3-venv python3-pip git curl gnupg apt-transport-https build-essential \
  libssl-dev libffi-dev libpython3-dev auditd rsyslog cron sudo iptables

# ---- users ----
id mirage >/dev/null 2>&1 || useradd --system --home /var/lib/mirage-mesh --shell /usr/sbin/nologin --groups adm mirage
id cowrie >/dev/null 2>&1 || useradd --system --home /opt/cowrie-run --shell /usr/sbin/nologin cowrie
usermod -aG cowrie mirage
mkuser() { id "$1" >/dev/null 2>&1 || useradd --create-home --shell /bin/bash "$1"; }
for u in backup-admin backup-admin2; do mkuser "$u"; echo "$u:$LAB_PW" | chpasswd; done
mkuser deploy;  echo "deploy:$(head -c 24 /dev/urandom | base64)" | chpasswd   # password unknown on purpose
mkuser alice;   usermod -aG sudo alice
echo 'alice ALL=(ALL) NOPASSWD:ALL' > /etc/sudoers.d/90-lab-alice; chmod 440 /etc/sudoers.d/90-lab-alice
install -d -m 700 -o alice -g alice /home/alice/.ssh
install -m 600 -o alice -g alice "$U/lab_admin.pub" /home/alice/.ssh/authorized_keys
# backup-admin must never be a sudoer (Q2)
gpasswd -d backup-admin sudo 2>/dev/null || true

# ---- data decoy: honeytoken + auditd ----
install -d -m 755 /opt/backup/.aws
python3 -I "$U/deploy/honeytoken/generate.py" /opt/backup/.aws/credentials
printf '[default]\nregion = us-east-1\n' > /opt/backup/.aws/config; chmod 644 /opt/backup/.aws/config
sed -i 's/^log_group.*/log_group = adm/' /etc/audit/auditd.conf
grep -q '^log_group = adm' /etc/audit/auditd.conf || echo 'log_group = adm' >> /etc/audit/auditd.conf
install -m 640 "$U/deploy/auditd/mirage-mesh.rules" /etc/audit/rules.d/mirage-mesh.rules
chgrp adm /var/log/audit && chmod 750 /var/log/audit
systemctl enable auditd; systemctl restart auditd || service auditd restart
augenrules --load
auditctl -l | grep -q mirage_honeytoken

# ---- system decoy support: rsyslog (auth.log) + cron noise for the benign corpus ----
systemctl enable --now rsyslog
echo '* * * * * root /usr/bin/true' > /etc/cron.d/mirage-lab; chmod 644 /etc/cron.d/mirage-lab

# ---- mirage-mesh venv + config ----
install -d /opt/mirage-mesh
rm -rf /opt/mirage-mesh/pkg && mkdir -p /opt/mirage-mesh/pkg
cp -r "$U/src" "$U/pyproject.toml" "$U/README.md" /opt/mirage-mesh/pkg/
python3 -m venv /opt/mirage-mesh/venv
/opt/mirage-mesh/venv/bin/pip install --quiet --upgrade pip
/opt/mirage-mesh/venv/bin/pip install --quiet "/opt/mirage-mesh/pkg[decoy]"
install -d -m 755 /etc/mirage-mesh
sed "s/@DECOY_IP@/${DECOY_IP}/g" "$U/deploy/lab/mirage_mesh.lab.toml" > /etc/mirage-mesh/mirage_mesh.toml
install -d -m 2775 -o mirage -g adm /var/log/mirage-mesh
install -d -m 750 -o mirage -g mirage /var/lib/mirage-mesh

# ---- Cowrie (pinned tag) ----
if [ ! -d /opt/cowrie/src/.git ]; then
  install -d -o root -g root /opt/cowrie
  git clone --quiet --depth 1 --branch "$COWRIE_TAG" https://github.com/cowrie/cowrie /opt/cowrie/src
fi
python3 -m venv /opt/cowrie/venv
/opt/cowrie/venv/bin/pip install --quiet --upgrade pip
SETUPTOOLS_SCM_PRETEND_VERSION="${COWRIE_TAG#v}" /opt/cowrie/venv/bin/pip install --quiet /opt/cowrie/src
install -d -m 755 -o cowrie -g cowrie /opt/cowrie-run
if [ ! -f /opt/cowrie-run/etc/cowrie.cfg ]; then   # `cowrie init` refuses to overwrite and is not idempotent
  (cd /opt/cowrie-run && sudo -u cowrie /opt/cowrie/venv/bin/cowrie init)
fi
install -m 644 -o cowrie -g cowrie "$U/deploy/cowrie/cowrie.cfg" /opt/cowrie-run/etc/cowrie.cfg
install -m 644 -o cowrie -g cowrie "$U/deploy/cowrie/userdb.txt" /opt/cowrie-run/etc/userdb.txt
chmod -R g+rX,o+rX /opt/cowrie-run

# ---- systemd units ----
for f in cowrie.service mirage-mesh-tail@.service mirage-mesh-fake-admin.service mirage-mesh-redirect.service; do
  sed "s/@DECOY_IP@/${DECOY_IP}/g" "$U/deploy/systemd/$f" > "/etc/systemd/system/$f"
done
systemctl daemon-reload
systemctl enable --now cowrie.service mirage-mesh-fake-admin.service \
  mirage-mesh-tail@network.service mirage-mesh-tail@system.service mirage-mesh-tail@data.service

# ---- Wazuh agent (pinned) + active-response wrapper ----
curl -fsS https://packages.wazuh.com/key/GPG-KEY-WAZUH | gpg --no-default-keyring --keyring gnupg-ring:/usr/share/keyrings/wazuh.gpg --import
chmod 644 /usr/share/keyrings/wazuh.gpg
echo "deb [signed-by=/usr/share/keyrings/wazuh.gpg] https://packages.wazuh.com/4.x/apt/ stable main" > /etc/apt/sources.list.d/wazuh.list
apt-get update -y
apt-cache madison wazuh-agent | grep -F "${WAZUH_VERSION}-1" >/dev/null || { echo "FATAL: wazuh-agent ${WAZUH_VERSION}-1 not in repo"; exit 1; }
WAZUH_MANAGER="$WAZUH_IP" apt-get install -y "wazuh-agent=${WAZUH_VERSION}-1"
apt-mark hold wazuh-agent
grep -q 'mirage-mesh/network-ssh' /var/ossec/etc/ossec.conf || cat "$U/deploy/lab/wazuh/agent-localfile.xml" >> /var/ossec/etc/ossec.conf
install -o root -g wazuh -m 750 "$U/deploy/lab/ar/mirage_mesh_handler" /var/ossec/active-response/bin/mirage_mesh_handler
systemctl enable --now wazuh-agent

install -m 755 "$U/deploy/lab/verify-decoy.sh" /usr/local/bin/verify-decoy.sh
echo "decoy host provisioned. Next: verify-decoy.sh, snapshot, then the 'harden' provisioner."
