#!/usr/bin/env bash
# =============================================================================
#  Kestrel SOC - copy .env values into a Kubernetes overlay secret file.
#
#  Usage: ./scripts/create-secrets.sh [hybrid|standalone]
#  Output: deploy/kubernetes/overlays/<overlay>/secrets.env  (git-ignored)
# =============================================================================
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OVERLAY="${1:-hybrid}"
ENV_FILE="$ROOT/.env"
TARGET_DIR="$ROOT/deploy/kubernetes/overlays/$OVERLAY"
TARGET="$TARGET_DIR/secrets.env"

case "$OVERLAY" in
  hybrid)     DB_HOST="host.minikube.internal"; REDIS_HOST="host.minikube.internal" ;;
  standalone) DB_HOST="kestrel-postgres";       REDIS_HOST="kestrel-redis" ;;
  *) echo "Unknown overlay '$OVERLAY' (use hybrid or standalone)"; exit 1 ;;
esac

[[ -f "$ENV_FILE" ]] || { echo "No $ENV_FILE. Run: make bootstrap"; exit 1; }
[[ -d "$TARGET_DIR" ]] || { echo "Missing $TARGET_DIR"; exit 1; }

get() { grep -E "^${1}=" "$ENV_FILE" | head -1 | cut -d= -f2-; }

DB_PASSWORD="$(get POSTGRES_PASSWORD)"
REDIS_PASSWORD="$(get REDIS_PASSWORD)"

cat > "$TARGET" <<EOF
KESTREL_SECRET_KEY=$(get KESTREL_SECRET_KEY)
KESTREL_DATABASE_URL=postgresql+psycopg://kestrel:${DB_PASSWORD}@${DB_HOST}:5432/kestrel
KESTREL_REDIS_URL=redis://:${REDIS_PASSWORD}@${REDIS_HOST}:6379/0
KESTREL_INDEXER_PASSWORD=$(get KESTREL_INDEXER_PASSWORD)
KESTREL_WAZUH_API_PASSWORD=$(get KESTREL_WAZUH_API_PASSWORD)
KESTREL_BOOTSTRAP_ADMIN_PASSWORD=$(get KESTREL_BOOTSTRAP_ADMIN_PASSWORD)
KESTREL_BOOTSTRAP_ANALYST_PASSWORD=$(get KESTREL_BOOTSTRAP_ANALYST_PASSWORD)
KESTREL_BOOTSTRAP_API_KEY=$(get KESTREL_BOOTSTRAP_API_KEY)
POSTGRES_PASSWORD=${DB_PASSWORD}
REDIS_PASSWORD=${REDIS_PASSWORD}
EOF

chmod 600 "$TARGET"
echo "Wrote $TARGET (mode 600). It is git-ignored; delete it after the demo."
