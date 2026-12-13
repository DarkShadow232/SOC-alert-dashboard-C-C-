#!/usr/bin/env bash
# =============================================================================
#  Kestrel SOC - print the credentials from .env for the demonstration.
#  Values are read, never written. Keep this terminal out of recordings.
# =============================================================================
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ENV_FILE="$ROOT/.env"

[[ -f "$ENV_FILE" ]] || { echo "No $ENV_FILE. Run: make bootstrap"; exit 1; }

get() { grep -E "^${1}=" "$ENV_FILE" | head -1 | cut -d= -f2-; }

ADMIN_EMAIL="$(get KESTREL_BOOTSTRAP_ADMIN_EMAIL)"
ADMIN_PASSWORD="$(get KESTREL_BOOTSTRAP_ADMIN_PASSWORD)"
ANALYST_EMAIL="$(get KESTREL_BOOTSTRAP_ANALYST_EMAIL)"
ANALYST_PASSWORD="$(get KESTREL_BOOTSTRAP_ANALYST_PASSWORD)"
API_KEY="$(get KESTREL_BOOTSTRAP_API_KEY)"
ORIGIN="$(get KESTREL_PUBLIC_ORIGIN)"
INDEXER_PASSWORD="$(get WAZUH_INDEXER_PASSWORD)"

cat <<EOF
Kestrel SOC - demonstration credentials
---------------------------------------
Dashboard        ${ORIGIN:-http://localhost:8080}
Admin            ${ADMIN_EMAIL}  /  ${ADMIN_PASSWORD}
Analyst          ${ANALYST_EMAIL}  /  ${ANALYST_PASSWORD}
Ingest API key   ${API_KEY}
Wazuh indexer    admin / ${INDEXER_PASSWORD}

Ingest example:
  curl -sS -X POST ${ORIGIN:-http://localhost:8080}/api/v1/ingest \\
    -H "X-API-Key: ${API_KEY}" -H "Content-Type: application/json" \\
    -d '{"event_type":"login_failed","username":"maya","src_ip":"203.0.113.66"}'

Reminder: these are lab credentials for synthetic data only.
EOF
