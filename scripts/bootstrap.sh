#!/usr/bin/env bash
# =============================================================================
#  Kestrel SOC - bootstrap a local .env with strong, unique secrets.
#
#  Usage:  ./scripts/bootstrap.sh [--force]
#  Never commit the generated .env. Re-running without --force is a no-op.
# =============================================================================
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ENV_FILE="$ROOT/.env"
TEMPLATE="$ROOT/.env.example"

if [[ -f "$ENV_FILE" && "${1:-}" != "--force" ]]; then
  echo "Refusing to overwrite existing $ENV_FILE (use --force to replace)."
  echo "Show credentials with: make creds"
  exit 0
fi

[[ -f "$TEMPLATE" ]] || { echo "Missing $TEMPLATE"; exit 1; }

rand_hex() { openssl rand -hex "${1:-32}"; }
rand_alnum() {
  openssl rand -base64 48 | tr -dc 'A-Za-z0-9' | head -c "${1:-20}"
}
rand_key() {
  printf 'kst_live_%s' "$(openssl rand -base64 42 | tr '+/' '-_' | tr -d '=\n' | head -c 48)"
}

SECRET_KEY="$(rand_hex 32)"
DB_PASSWORD="$(rand_alnum 28)"
REDIS_PASSWORD="$(rand_alnum 28)"
ADMIN_PASSWORD="Kestrel!$(rand_alnum 14)"
ANALYST_PASSWORD="Signal!$(rand_alnum 14)"
API_KEY="$(rand_key)"

# Wazuh's demo internal_users.yml ships a bcrypt hash for "SecretPassword".
# Keep the lab value in sync; `deploy/wazuh/README.md` explains rotation.
WAZUH_INDEXER_PASSWORD="SecretPassword"
# Wazuh rejects API passwords without mixed case, a digit and a symbol.
WAZUH_API_PASSWORD="Wazuh!$(rand_alnum 20)"

cp "$TEMPLATE" "$ENV_FILE"

set_value() {
  local key="$1" value="$2"
  # Values are generated alphanumeric (plus a short prefix), so `|` is safe.
  sed -i "s|^${key}=.*|${key}=${value}|" "$ENV_FILE"
}

set_value KESTREL_SECRET_KEY            "$SECRET_KEY"
set_value KESTREL_DATABASE_URL          "postgresql+psycopg://kestrel:${DB_PASSWORD}@postgres:5432/kestrel"
set_value KESTREL_REDIS_URL             "redis://:${REDIS_PASSWORD}@redis:6379/0"
set_value KESTREL_INDEXER_PASSWORD      "$WAZUH_INDEXER_PASSWORD"
set_value KESTREL_WAZUH_API_PASSWORD    "$WAZUH_API_PASSWORD"
set_value KESTREL_BOOTSTRAP_ADMIN_PASSWORD   "$ADMIN_PASSWORD"
set_value KESTREL_BOOTSTRAP_ANALYST_PASSWORD "$ANALYST_PASSWORD"
set_value KESTREL_BOOTSTRAP_API_KEY     "$API_KEY"
set_value POSTGRES_PASSWORD             "$DB_PASSWORD"
set_value REDIS_PASSWORD                "$REDIS_PASSWORD"
set_value WAZUH_INDEXER_PASSWORD        "$WAZUH_INDEXER_PASSWORD"
set_value WAZUH_API_PASSWORD            "$WAZUH_API_PASSWORD"

chmod 600 "$ENV_FILE"

cat <<EOF

  Kestrel SOC environment created: $ENV_FILE (mode 600)

  Dashboard       http://localhost:8080
  Admin           admin@kestrel.local / $ADMIN_PASSWORD
  Analyst         analyst@kestrel.local / $ANALYST_PASSWORD
  Ingest key      $API_KEY

  Wazuh indexer   admin / $WAZUH_INDEXER_PASSWORD   (lab default; rotate it)

  Next:
    make up            # core stack: nginx + dashboard + PostgreSQL + Redis
    make up-wazuh      # core stack + Wazuh indexer/manager (run make certs first)
    make creds         # show these values again

  Do not commit .env, and do not paste real credentials into the report.
EOF
