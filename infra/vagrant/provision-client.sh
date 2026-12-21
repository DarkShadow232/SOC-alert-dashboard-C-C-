#!/usr/bin/env bash
# Client VM baseline: curl/gnupg for the Wazuh repository, plus tooling.
set -euxo pipefail

export DEBIAN_FRONTEND=noninteractive
apt-get update
apt-get install -y ca-certificates curl gnupg openssl jq tcpdump python3

cat >/etc/profile.d/kestrel.sh <<'EOF'
export KESTREL_SERVER_IP=10.10.30.20
EOF

echo "Client VM ready. Next:"
echo "  cd /vagrant && sudo ./deploy/client/install-agent.sh 10.10.30.20 kestrel-client"
