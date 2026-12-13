#!/usr/bin/env bash
# =============================================================================
#  Kestrel SOC - end-to-end smoke test against a running deployment.
#
#  Usage: ./scripts/smoke-test.sh [http://localhost:8080]
#  Requires: curl. Reads credentials from .env.
#  Exits non-zero on the first failed check.
# =============================================================================
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ENV_FILE="$ROOT/.env"
BASE="${1:-http://localhost:8080}"
JAR="$(mktemp)"
trap 'rm -f "$JAR"' EXIT

get() { grep -E "^${1}=" "$ENV_FILE" | head -1 | cut -d= -f2-; }
ADMIN_EMAIL="$(get KESTREL_BOOTSTRAP_ADMIN_EMAIL)"
ADMIN_PASSWORD="$(get KESTREL_BOOTSTRAP_ADMIN_PASSWORD)"
API_KEY="$(get KESTREL_BOOTSTRAP_API_KEY)"

pass=0
check() {
  local name="$1" expected="$2" actual="$3"
  if [[ "$actual" == "$expected" ]]; then
    printf '  ok   %-38s %s\n' "$name" "$actual"
    pass=$((pass + 1))
  else
    printf '  FAIL %-38s expected %s, got %s\n' "$name" "$expected" "$actual" >&2
    exit 1
  fi
}

echo "Kestrel SOC smoke test -> $BASE"

check "healthz" 200 "$(curl -s -o /dev/null -w '%{http_code}' "$BASE/healthz")"
check "readyz" 200 "$(curl -s -o /dev/null -w '%{http_code}' "$BASE/readyz")"
check "login page" 200 "$(curl -s -o /dev/null -w '%{http_code}' "$BASE/login")"
check "anonymous redirect" 303 "$(curl -s -o /dev/null -w '%{http_code}' "$BASE/")"

check "authenticated login" 303 "$(curl -s -o /dev/null -w '%{http_code}' \
  -c "$JAR" -X POST "$BASE/login" \
  --data-urlencode "email=$ADMIN_EMAIL" \
  --data-urlencode "password=$ADMIN_PASSWORD" \
  --data-urlencode "next=/" )"

for path in / /alerts /agents /detections /audit /settings; do
  check "page $path" 200 "$(curl -s -b "$JAR" -o /dev/null -w '%{http_code}' "$BASE$path")"
done

check "alert API" 200 "$(curl -s -b "$JAR" -o /dev/null -w '%{http_code}' "$BASE/api/v1/alerts")"
check "rules API" 200 "$(curl -s -b "$JAR" -o /dev/null -w '%{http_code}' "$BASE/api/v1/rules")"
check "metrics" 200 "$(curl -s -b "$JAR" -o /dev/null -w '%{http_code}' "$BASE/metrics")"

if [[ -n "$API_KEY" ]]; then
  body='{"event_type":"login_failed","username":"smoke","src_ip":"203.0.113.250","host":"smoke-test","source":"smoke"}'
  check "ingest accepts event" 202 "$(curl -s -o /dev/null -w '%{http_code}' \
    -X POST "$BASE/api/v1/ingest" -H "Content-Type: application/json" \
    -H "X-API-Key: $API_KEY" -d "$body")"
  check "ingest rejects bad key" 401 "$(curl -s -o /dev/null -w '%{http_code}' \
    -X POST "$BASE/api/v1/ingest" -H "Content-Type: application/json" \
    -H "X-API-Key: wrong-key" -d "$body")"
fi

echo "PASS ($pass checks)"
