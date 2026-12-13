#!/usr/bin/env bash
# =============================================================================
#  Kestrel SOC - rotate the Wazuh indexer/admin password.
#
#  The lab starts with the official demo hash ("SecretPassword") because the
#  internal user database is a static YAML file. This helper generates a bcrypt
#  hash inside the indexer image and prints the exact steps, so the demo never
#  ships a real password in Git.
#
#  Usage: ./scripts/rotate-wazuh-password.sh
# =============================================================================
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
NEW_PASSWORD="${1:-$(openssl rand -base64 36 | tr -dc 'A-Za-z0-9' | head -c 28)}"

echo "Generating bcrypt hash in the indexer image..."
HASH="$(docker run --rm wazuh/wazuh-indexer:4.14.4 \
  bash -lc "echo '$NEW_PASSWORD' | /usr/share/wazuh-indexer/plugins/opensearch-security/tools/hash.sh -p" 2>/dev/null | tail -1)"

if [[ -z "$HASH" || "$HASH" != \$2* ]]; then
  echo "Could not generate a bcrypt hash automatically." >&2
  echo "Enter the indexer container and run:" >&2
  echo "  /usr/share/wazuh-indexer/plugins/opensearch-security/tools/hash.sh" >&2
  exit 1
fi

cat <<EOF

New password:  $NEW_PASSWORD
bcrypt hash:   $HASH

1. Replace the admin hash in deploy/wazuh/config/wazuh_indexer/internal_users.yml.
2. Set WAZUH_INDEXER_PASSWORD=$NEW_PASSWORD and KESTREL_INDEXER_PASSWORD=$NEW_PASSWORD in .env.
3. Restart the tier:  docker compose --profile wazuh up -d --force-recreate wazuh.indexer
4. Apply the security config:
     docker compose exec wazuh.indexer bash -lc \\
       'export INSTALLATION_DIR=/usr/share/wazuh-indexer; \\
        export JAVA_HOME=/usr/share/wazuh-indexer/jdk; \\
        /usr/share/wazuh-indexer/plugins/opensearch-security/tools/securityadmin.sh \\
        -cd /usr/share/wazuh-indexer/config/opensearch-security \\
        -icl -nhnv -cacert /usr/share/wazuh-indexer/config/certs/root-ca.pem \\
        -cert /usr/share/wazuh-indexer/config/certs/admin.pem \\
        -key /usr/share/wazuh-indexer/config/certs/admin-key.pem'
5. Verify: make smoke

The generated hash is not written to disk by this script.
EOF
