#!/usr/bin/env bash
# =============================================================================
#  Kestrel SOC - client VM provisioning (Stage 1-4, same for every model).
#
#  Usage (as root, from the repository root):
#      sudo ./deploy/client/install-agent.sh <manager-ip> [agent-name]
#
#  Installs the Wazuh agent, a hardened custom ossec.conf and the synthetic
#  workload service. The manager must be reachable on 1514/tcp.
# =============================================================================
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
MANAGER_IP="${1:-}"
AGENT_NAME="${2:-$(hostname -s)}"

if [[ -z "$MANAGER_IP" ]]; then
  echo "Usage: sudo $0 <manager-ip> [agent-name]" >&2
  echo "Example: sudo $0 192.168.56.20 kestrel-client" >&2
  exit 1
fi
[[ $EUID -eq 0 ]] || { echo "Run as root: sudo $0 $*"; exit 1; }

echo "==> Checking manager reachability ($MANAGER_IP:1514)"
if ! timeout 3 bash -c "</dev/tcp/${MANAGER_IP}/1514" 2>/dev/null; then
  echo "    warning: 1514/tcp is not reachable yet; the agent will retry."
fi

echo "==> Adding the official Wazuh apt repository"
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq curl gnupg ca-certificates lsb-release

install -d -m 0755 /usr/share/keyrings
curl -fsSL https://packages.wazuh.com/key/GPG-KEY-WAZUH \
  | gpg --dearmor > /usr/share/keyrings/wazuh.gpg
chmod 0644 /usr/share/keyrings/wazuh.gpg
echo "deb [signed-by=/usr/share/keyrings/wazuh.gpg] https://packages.wazuh.com/4.x/apt/ stable main" \
  > /etc/apt/sources.list.d/wazuh.list

apt-get update -qq
WAZUH_MANAGER="$MANAGER_IP" WAZUH_AGENT_NAME="$AGENT_NAME" \
  apt-get install -y -qq wazuh-agent

echo "==> Installing the Kestrel agent policy"
sed "s/MANAGER_IP/${MANAGER_IP}/g" "$ROOT/deploy/client/ossec.conf" \
  > /var/ossec/etc/ossec.conf
chown root:wazuh /var/ossec/etc/ossec.conf
chmod 0640 /var/ossec/etc/ossec.conf

echo "==> Installing the synthetic workload"
id -u kestrel-demo >/dev/null 2>&1 || \
  useradd --system --home /var/lib/kestrel-demo --shell /usr/sbin/nologin kestrel-demo
install -d -o kestrel-demo -g kestrel-demo -m 0750 /var/log/kestrel /var/lib/kestrel-demo
install -m 0755 "$ROOT/scripts/client_demo_logger.py" /usr/local/bin/kestrel-demo-logger.py
install -m 0644 "$ROOT/deploy/client/kestrel-demo-logger.service" \
  /etc/systemd/system/kestrel-demo-logger.service
install -m 0644 "$ROOT/deploy/client/kestrel-demo.logrotate" \
  /etc/logrotate.d/kestrel-demo

# Seed one line so the agent has a file to follow immediately.
sudo -u kestrel-demo /usr/local/bin/kestrel-demo-logger.py --once --host "$AGENT_NAME" \
  --log /var/log/kestrel/demo.log || true

systemctl daemon-reload
systemctl enable --now kestrel-demo-logger.service
systemctl enable wazuh-agent
systemctl restart wazuh-agent

sleep 5
echo "==> Agent status"
/var/ossec/bin/wazuh-control info || true
systemctl --no-pager --lines=5 status wazuh-agent || true

cat <<EOF

Client VM configured.

  Manager        $MANAGER_IP:1514/tcp
  Agent name     $AGENT_NAME
  Agent config   /var/ossec/etc/ossec.conf
  Agent log      /var/ossec/logs/ossec.log
  Demo log       /var/log/kestrel/demo.log
  Demo service   systemctl status kestrel-demo-logger

Check enrollment on the server:
  docker compose exec wazuh.manager /var/ossec/bin/agent_control -l
  # or, for a native install:
  sudo /var/ossec/bin/agent_control -l
EOF
