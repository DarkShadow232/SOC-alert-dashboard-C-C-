#!/usr/bin/env bash
# =============================================================================
#  Kestrel SOC - Stage 1 installer (native services on the server VM).
#
#  Usage (as root, from the repository root):
#      sudo ./deploy/vm/install.sh
#
#  Installs: Python virtualenv, PostgreSQL database, systemd unit, Nginx site.
#  The Wazuh indexer/manager are installed separately from the official apt
#  repository; see docs/03-deployment-runbook.md (Stage 1).
# =============================================================================
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
APP_DIR=/opt/kestrel/dashboard
DATA_DIR=/var/lib/kestrel
CONF_DIR=/etc/kestrel
ENV_FILE="$CONF_DIR/kestrel.env"
SERVICE=kestrel-dashboard

[[ $EUID -eq 0 ]] || { echo "Run as root: sudo $0"; exit 1; }

rand_alnum() { openssl rand -base64 48 | tr -dc 'A-Za-z0-9' | head -c "${1:-24}"; }
rand_key()   { printf 'kst_live_%s' "$(openssl rand -base64 42 | tr '+/' '-_' | tr -d '=\n' | head -c 48)"; }

echo "==> Installing packages"
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq python3 python3-venv python3-pip postgresql postgresql-contrib nginx curl rsync openssl

echo "==> Creating service account and directories"
id -u kestrel >/dev/null 2>&1 || useradd --system --home /opt/kestrel --shell /usr/sbin/nologin kestrel
install -d -o kestrel -g kestrel -m 0755 /opt/kestrel "$APP_DIR"
install -d -o kestrel -g kestrel -m 0750 "$DATA_DIR"
install -d -o root -g kestrel -m 0750 "$CONF_DIR"

echo "==> Copying application"
rsync -a --delete \
  --exclude '.venv' --exclude '__pycache__' --exclude 'data' --exclude 'tests' \
  "$ROOT/dashboard/" "$APP_DIR/"
chown -R kestrel:kestrel /opt/kestrel

echo "==> Building virtualenv"
python3 -m venv "$APP_DIR/.venv"
"$APP_DIR/.venv/bin/pip" install --quiet --upgrade pip
"$APP_DIR/.venv/bin/pip" install --quiet -r "$APP_DIR/requirements.txt"

echo "==> Provisioning PostgreSQL"
if [[ -f "$ENV_FILE" ]]; then
  DB_PASSWORD="$(grep -E '^KESTREL_DATABASE_URL=' "$ENV_FILE" | sed -E 's|.*://kestrel:([^@]+)@.*|\1|')"
  [[ -n "$DB_PASSWORD" ]] || DB_PASSWORD="$(rand_alnum 28)"
else
  DB_PASSWORD="$(rand_alnum 28)"
fi
if ! sudo -u postgres psql -tAc "SELECT 1 FROM pg_roles WHERE rolname='kestrel'" | grep -q 1; then
  sudo -u postgres psql -c "CREATE ROLE kestrel LOGIN PASSWORD '${DB_PASSWORD}'"
else
  sudo -u postgres psql -c "ALTER ROLE kestrel WITH PASSWORD '${DB_PASSWORD}'"
fi
if ! sudo -u postgres psql -tAc "SELECT 1 FROM pg_database WHERE datname='kestrel'" | grep -q 1; then
  sudo -u postgres createdb -O kestrel kestrel
fi
sudo -u postgres psql -d kestrel -c "CREATE EXTENSION IF NOT EXISTS pg_trgm; ALTER DATABASE kestrel SET timezone TO 'UTC';" >/dev/null

echo "==> Writing $ENV_FILE"
if [[ -f "$ENV_FILE" ]]; then
  echo "    keeping existing environment file"
else
  ADMIN_PASSWORD="Kestrel!$(rand_alnum 14)"
  ANALYST_PASSWORD="Signal!$(rand_alnum 14)"
  API_KEY="$(rand_key)"
  SERVER_IP="$(hostname -I | awk '{print $1}')"
  cat > "$ENV_FILE" <<EOF
KESTREL_ENV=production
KESTREL_VERSION=1.0.0
KESTREL_PUBLIC_ORIGIN=http://${SERVER_IP}
KESTREL_LOG_LEVEL=INFO
KESTREL_SECRET_KEY=$(openssl rand -hex 32)
KESTREL_SESSION_TTL_MINUTES=480
KESTREL_SECURE_COOKIES=false
KESTREL_DATABASE_URL=postgresql+psycopg://kestrel:${DB_PASSWORD}@127.0.0.1:5432/kestrel
KESTREL_REDIS_URL=
KESTREL_INDEXER_URL=https://127.0.0.1:9200
KESTREL_INDEXER_USERNAME=admin
KESTREL_INDEXER_PASSWORD=SecretPassword
KESTREL_INDEXER_VERIFY_TLS=false
KESTREL_INDEXER_TENANT_FIELD=data.tenant
KESTREL_INDEXER_POLL_SECONDS=45
KESTREL_WAZUH_API_URL=https://127.0.0.1:55000
KESTREL_WAZUH_API_USERNAME=wazuh-wui
KESTREL_WAZUH_API_PASSWORD=Wazuh!$(rand_alnum 20)
KESTREL_BOOTSTRAP_TENANT=Kestrel Labs
KESTREL_BOOTSTRAP_TENANT_SLUG=kestrel-labs
KESTREL_BOOTSTRAP_ADMIN_EMAIL=admin@kestrel.local
KESTREL_BOOTSTRAP_ADMIN_PASSWORD=${ADMIN_PASSWORD}
KESTREL_BOOTSTRAP_ANALYST_EMAIL=analyst@kestrel.local
KESTREL_BOOTSTRAP_ANALYST_PASSWORD=${ANALYST_PASSWORD}
KESTREL_BOOTSTRAP_API_KEY=${API_KEY}
KESTREL_DEMO_MODE=true
KESTREL_DEMO_SEED=true
KESTREL_TRUST_PROXY=true
KESTREL_INGEST_RATE_PER_MIN=600
EOF
  chown root:kestrel "$ENV_FILE"
  chmod 0640 "$ENV_FILE"
  echo
  echo "  Admin     admin@kestrel.local / $ADMIN_PASSWORD"
  echo "  Analyst   analyst@kestrel.local / $ANALYST_PASSWORD"
  echo "  API key   $API_KEY"
  echo "  Stored in $ENV_FILE (root:kestrel 0640)."
fi

echo "==> Installing systemd unit"
install -m 0644 "$ROOT/deploy/vm/kestrel-dashboard.service" "/etc/systemd/system/${SERVICE}.service"
systemctl daemon-reload
systemctl enable "$SERVICE"
systemctl restart "$SERVICE"

echo "==> Installing Nginx site"
install -m 0644 "$ROOT/deploy/vm/nginx-kestrel.conf" /etc/nginx/sites-available/kestrel
ln -sf /etc/nginx/sites-available/kestrel /etc/nginx/sites-enabled/kestrel
rm -f /etc/nginx/sites-enabled/default
nginx -t
systemctl enable nginx
systemctl reload nginx

sleep 2
echo "==> Health checks"
curl -fsS http://127.0.0.1:8000/healthz && echo
curl -fsS -o /dev/null -w 'Nginx /login -> %{http_code}\n' http://127.0.0.1/login

cat <<EOF

Kestrel SOC is running on this VM.

  Dashboard   http://$(hostname -I | awk '{print $1}')/
  Service     systemctl status $SERVICE
  Logs        journalctl -u $SERVICE -f
  Env file    $ENV_FILE

Still required for the VM stage:
  1. Install wazuh-indexer, wazuh-manager and wazuh-dashboard from the
     official Wazuh 4.x apt repository (docs/03-deployment-runbook.md).
  2. Install the Wazuh agent on the client VM and point it at this host.
  3. Rotate the Wazuh demo password before recording the demonstration.
EOF
