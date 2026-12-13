#!/usr/bin/env bash
# =============================================================================
#  Kestrel SOC - back up the triage store.
#
#  Usage: ./scripts/backup.sh [output-directory]
#  The Wazuh indexer holds raw alerts and is reproducible from the manager;
#  PostgreSQL holds triage decisions that cannot be regenerated.
# =============================================================================
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DEST="${1:-$ROOT/backups}"
STAMP="$(date -u '+%Y%m%dT%H%M%SZ')"
FILE="$DEST/kestrel-postgres-$STAMP.sql.gz"

mkdir -p "$DEST"
chmod 700 "$DEST"

echo "Dumping PostgreSQL -> $FILE"
docker compose -f "$ROOT/docker-compose.yml" exec -T postgres \
  pg_dump --no-owner --no-privileges -U kestrel -d kestrel | gzip -9 > "$FILE"

chmod 600 "$FILE"
echo "Wrote $(du -h "$FILE" | cut -f1) backup."

# Keep the five most recent dumps.
ls -1t "$DEST"/kestrel-postgres-*.sql.gz 2>/dev/null | tail -n +6 | while read -r old; do
  echo "Removing old backup $old"
  rm -f "$old"
done

echo "Restore with: gunzip -c $FILE | docker compose exec -T postgres psql -U kestrel -d kestrel"
