#!/usr/bin/env bash
# =============================================================================
#  Kestrel SOC - capture the numbers used in the report.
#
#  Usage: ./scripts/measure.sh [http://localhost:8080] [output.md]
#  Prints a Markdown fragment with latency, container footprint and inventory.
# =============================================================================
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BASE="${1:-http://localhost:8080}"
OUT="${2:-$ROOT/docs/measurements-raw.md}"
ENV_FILE="$ROOT/.env"

get() { [[ -f "$ENV_FILE" ]] && grep -E "^${1}=" "$ENV_FILE" | head -1 | cut -d= -f2- || true; }
ADMIN_EMAIL="$(get KESTREL_BOOTSTRAP_ADMIN_EMAIL)"
ADMIN_PASSWORD="$(get KESTREL_BOOTSTRAP_ADMIN_PASSWORD)"

JAR="$(mktemp)"
trap 'rm -f "$JAR"' EXIT
if [[ -n "$ADMIN_EMAIL" ]]; then
  curl -s -o /dev/null -c "$JAR" -X POST "$BASE/login" \
    --data-urlencode "email=$ADMIN_EMAIL" \
    --data-urlencode "password=$ADMIN_PASSWORD" --data-urlencode "next=/" || true
fi

time_endpoint() {
  local path="$1" n="${2:-15}" total=0 i code
  for ((i = 0; i < n; i++)); do
    code=$(curl -s -b "$JAR" -o /dev/null -w '%{http_code} %{time_total}' "$BASE$path")
    total=$(awk -v t="$total" -v v="${code#* }" 'BEGIN { printf "%.6f", t + v }')
  done
  awk -v p="$path" -v n="$n" -v t="$total" 'BEGIN { printf "| `%s` | %d | %.1f ms |\n", p, n, (t / n) * 1000 }'
}

mkdir -p "$(dirname "$OUT")"
{
  echo "## Measurement capture"
  echo
  echo "- Timestamp: $(date -u '+%Y-%m-%dT%H:%M:%SZ')"
  echo "- Target: $BASE"
  echo "- Host: $(uname -srm)"
  echo
  echo "### HTTP latency (curl, sequential, warm)"
  echo
  echo "| Endpoint | Samples | Mean |"
  echo "|---|---:|---:|"
  time_endpoint /healthz 20
  time_endpoint /login 15
  time_endpoint / 15
  time_endpoint /alerts 15
  time_endpoint /api/v1/alerts 15
  echo
  echo "### Container footprint"
  echo
  echo '```'
  docker stats --no-stream --format 'table {{.Name}}\t{{.CPUPerc}}\t{{.MemUsage}}\t{{.MemPerc}}' \
    $(docker compose -f "$ROOT/docker-compose.yml" ps -q) 2>/dev/null || echo "docker stats unavailable"
  echo '```'
  echo
  echo "### Kubernetes"
  echo
  echo '```'
  kubectl -n kestrel get pods -o wide 2>/dev/null || echo "kubectl unavailable"
  echo
  kubectl -n kestrel top pods 2>/dev/null || true
  echo '```'
  echo
  echo "### Data inventory"
  echo
  echo '```'
  docker compose -f "$ROOT/docker-compose.yml" exec -T postgres \
    psql -U kestrel -d kestrel -c \
    "SELECT (SELECT count(*) FROM events) AS events, (SELECT count(*) FROM alerts) AS alerts, (SELECT count(*) FROM tenants) AS tenants;" \
    2>/dev/null || echo "database unavailable"
  echo '```'
} | tee "$OUT"

echo
echo "Wrote $OUT"
