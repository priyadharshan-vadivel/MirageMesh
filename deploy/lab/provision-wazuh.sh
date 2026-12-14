#!/usr/bin/env bash
# Wazuh server VM. profile=manager: wazuh-manager only (pinned). profile=full: demo stack via the assistant.
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
: "${WAZUH_VERSION:?}" "${PROFILE:?}"
U=/tmp/mirage-upload

apt-get update -y
apt-get install -y curl gnupg apt-transport-https python3

if [ "$PROFILE" = "full" ]; then
  # DEMO ONLY. The assistant URL below is from memory of Wazuh's quickstart and is NOT verified here:
  # check it on the Wazuh quickstart page first. The assistant installs the newest 4.14 it ships, which
  # may differ from WAZUH_VERSION; we report that instead of hiding it.
  curl -fsSLO "https://packages.wazuh.com/4.14/wazuh-install.sh"
  bash ./wazuh-install.sh -a
  have=$(dpkg-query -W -f='${Version}' wazuh-manager)
  [ "$have" = "${WAZUH_VERSION}-1" ] || echo "WARNING: installed wazuh-manager $have != pinned ${WAZUH_VERSION}-1 (demo profile)"
else
  curl -fsS https://packages.wazuh.com/key/GPG-KEY-WAZUH | gpg --no-default-keyring --keyring gnupg-ring:/usr/share/keyrings/wazuh.gpg --import
  chmod 644 /usr/share/keyrings/wazuh.gpg
  echo "deb [signed-by=/usr/share/keyrings/wazuh.gpg] https://packages.wazuh.com/4.x/apt/ stable main" > /etc/apt/sources.list.d/wazuh.list
  apt-get update -y
  if ! apt-cache madison wazuh-manager | grep -F "${WAZUH_VERSION}-1" >/dev/null; then
    echo "FATAL: wazuh-manager ${WAZUH_VERSION}-1 is not in the apt repository. Available:"; apt-cache madison wazuh-manager
    exit 1
  fi
  apt-get install -y "wazuh-manager=${WAZUH_VERSION}-1"
  apt-mark hold wazuh-manager
fi

# rules + active-response definition (the handler script itself runs on the AGENT: location=local)
install -o root -g wazuh -m 660 "$U/deploy/wazuh/rules/mirage_mesh_rules.xml" /var/ossec/etc/rules/mirage_mesh_rules.xml
if ! grep -q 'mirage_mesh_handler' /var/ossec/etc/ossec.conf; then
  cat "$U/deploy/lab/wazuh/manager-ossec-additions.xml" >> /var/ossec/etc/ossec.conf
fi
install -m 755 "$U/deploy/lab/wazuh_logtest.py" /usr/local/bin/wazuh_logtest.py
systemctl enable wazuh-manager
systemctl restart wazuh-manager
sleep 5
systemctl is-active wazuh-manager
dpkg-query -W -f='wazuh-manager ${Version}\n' wazuh-manager
echo "wazuh server provisioned (profile=$PROFILE)"
