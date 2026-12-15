# Kestrel SOC — Deployment runbook

Operational instructions for all four models. Commands assume the repository root and a Linux
workstation with `make`, `git`, `openssl`, `curl`, Docker, `kubectl` and `minikube`.

The reference lab:

| Host | Address | Size | Role |
|---|---|---|---|
| `kestrel-server` | `192.168.56.20` | 2 vCPU / 6 GB | Nginx, dashboard, PostgreSQL, Redis, Wazuh, minikube |
| `kestrel-client` | `192.168.56.10` | 1 vCPU / 2 GB | Wazuh agent + synthetic workload |

Bring the VMs up with `infra/vagrant/Vagrantfile` (`vagrant up`) or create them manually in
VirtualBox (Ubuntu Server 22.04, host-only adapter on `192.168.56.0/24`). The repository is synced
to `/vagrant` by Vagrant, so every script below runs unchanged.

---

## 0. Shared preparation (all stages)

```bash
cd /vagrant                    # or the cloned repository
make bootstrap                 # writes .env (mode 600), unique secrets
make creds                     # record the logins for the demo
docker --version && docker compose version
```

`make bootstrap` produces:

- `KESTREL_SECRET_KEY` — 32 random bytes, used to sign session tokens.
- Separate PostgreSQL, Redis, Wazuh API and bootstrap-user passwords.
- A `kst_live_…` ingestion key for the bootstrap tenant.
- `.env` mode 600. It is in `.gitignore`; never commit it.

If `.env` already exists, `bootstrap` stops. Use `./scripts/bootstrap.sh --force` only when you
intend to rotate every secret (and reset the database volumes).

Sanity checks before deploying:

```bash
docker info >/dev/null && echo "docker ok"
ss -ltnp | grep -E ':(80|8080|5432|6379|9200|1514|30080)\b' || true   # look for port clashes
free -h                                                             # 4 GB free for the stack
```

### Working from Windows

The application itself is cross-platform (Python + FastAPI, SQLite fallback), and Docker Desktop,
minikube and VirtualBox all run on Windows. The **tooling in this repository is Linux/bash**:
the `Makefile`, every `scripts/*.sh` and the installers use bash syntax, `openssl` and `curl`.

| Piece | On Windows |
|---|---|
| `dashboard/` + tests | Native: `py -3.12 -m venv .venv`, then `pytest` |
| Compose / Kubernetes stages | Docker Desktop (WSL2 backend) + minikube; run the scripts inside WSL2 |
| `Makefile` and scripts | Use **WSL2** (Ubuntu) or Git Bash, not `cmd.exe`/PowerShell |
| Vagrant VMs | Works natively; the guests are Ubuntu, so provisioning is unchanged |
| Stage 1 native install | Linux only (systemd + Nginx). Use the server VM. |
| Wazuh agent | Wazuh ships a Windows MSI; the apt-based `install-agent.sh` is for the Ubuntu client VM |

From WSL2, keep the repository on the Linux filesystem (`~/kestrel-soc`, not `/mnt/c/...`) so file
permissions, `.env` mode 600 and Docker bind mounts behave correctly. Windows paths are still fine
for a native Python-only run of the dashboard.

Port check on Windows (PowerShell): `netstat -ano | findstr :8080`.

---

## 1. Stage 2 — Containers with Compose (recommended first)

### 1.1 Core stack

```bash
make up
make ps
make smoke
```

Expected: four healthy containers (`kestrel-nginx`, `kestrel-dashboard`, `kestrel-postgres`,
`kestrel-redis`) and `PASS (16 checks)`.

Open <http://localhost:8080>, sign in with the admin credentials from `make creds`.

What happens on first start:

1. PostgreSQL runs `deploy/compose/postgres/init.sql` (`pg_trgm`, UTC).
2. The dashboard creates the schema and seeds the tenant, admin, analyst, API key and two synthetic
   demo tenants.
3. 424 synthetic events are evaluated through the real detection engine, producing ~30 alerts.
4. One low-severity alert is pre-triaged to demonstrate the workflow.

Preview any port change:

```bash
KESTREL_HTTP_PORT=8090 docker compose up -d
```

### 1.2 Optional Wazuh tier

```bash
make certs          # generates TLS material under deploy/wazuh/config/certs (git-ignored)
make up-wazuh      # core + indexer + manager
make up-wazuh-ui   # same, plus the optional native Wazuh UI on https://localhost:5601
docker compose --profile wazuh ps
```

The native Wazuh UI is optional; Kestrel is the primary dashboard. If you start it, log in as
`admin` / `SecretPassword` and expect a self-signed certificate warning.

First boot takes 60–120 seconds (indexer initialisation). Verify:

```bash
source .env
curl -sk -u "admin:${WAZUH_INDEXER_PASSWORD}" https://localhost:9200/_cluster/health | jq
docker compose exec wazuh.manager /var/ossec/bin/wazuh-control info
```

Ports:

| Port | Service | Exposure |
|---|---|---|
| 8080 | Nginx → Kestrel dashboard | host |
| 5432 | PostgreSQL | host (needed by Stage 4) |
| 6379 | Redis (password required) | host (needed by Stage 4) |
| 9200 | Wazuh indexer (TLS) | host |
| 1514/1515 | Agent data / enrollment | host |
| 55000 | Wazuh manager API | host |
| 5601 | Optional native Wazuh UI (HTTPS) | host |
| 514/udp | Syslog | host |

### 1.3 Enroll the client VM

On `kestrel-client`:

```bash
cd /vagrant
sudo ./deploy/client/install-agent.sh 192.168.56.20 kestrel-client
```

The installer adds the official Wazuh apt repository, installs `wazuh-agent`, installs the hardened
`ossec.conf`, and starts `kestrel-demo-logger.service`.

Verify on the server:

```bash
docker compose exec wazuh.manager /var/ossec/bin/agent_control -l
docker compose exec wazuh.manager tail -n 20 /var/ossec/logs/alerts/alerts.json | jq -c '{rule:.rule.description, data:.data}'
```

You should see `kestrel-demo` events with `data.tenant`, `data.event`, `data.srcip`,
`data.dstuser` and rules
`100110`, `100120`, `100111`, `100121`, `100125`. Click **Settings → Sync** in the dashboard (admin)
or wait for the 45-second poll; imported alerts appear in the same queue with the **Wazuh** source
badge.

### 1.4 Synthetic traffic without an agent

```bash
make demo                                    # 60 s, mixed scenarios
python3 scripts/traffic_gen.py \
  --url http://localhost:8080/api/v1/ingest \
  --key "$(grep '^KESTREL_BOOTSTRAP_API_KEY=' .env | cut -d= -f2-)" \
  --scenario brute --rate 1 --duration 30
```

Scenarios: `benign`, `brute`, `spike`, `quiet`, `privileged`, `mixed`.

### 1.5 Teardown / reset

```bash
make down                    # stop, keep volumes
docker compose down -v       # stop and delete data (fresh demo next time)
make down-wazuh              # include Wazuh and demo profiles
```

---

## 2. Stage 4 — Hybrid (Kubernetes app, VM data tier)

Target: **2+ dashboard pods in minikube**, PostgreSQL/Redis/Wazuh on the server VM. This is the
architecture shown in the README diagram and the one recommended for the final demonstration.

### 2.1 Start the VM data tier

```bash
make up            # PostgreSQL + Redis + nginx + dashboard (dashboard may be stopped later)
make up-wazuh      # if the Wazuh path is part of the demo
```

The Compose file publishes 5432, 6379, 9200, 55000 and 1514/1515. Confirm from the host:

```bash
nc -z 192.168.56.20 5432 && nc -z 192.168.56.20 6379 && nc -z 192.168.56.20 9200
```

### 2.2 Start minikube

```bash
minikube start --driver=docker --cpus=2 --memory=3072 --addons=ingress,metrics-server
minikube status
kubectl get nodes
```

The Docker driver means the node runs inside a container on the server VM. `host.minikube.internal`
resolves to that VM, which is how the pods reach the data tier.

### 2.3 Build and deploy

```bash
make k8s-up          # creates secrets.env, builds and loads the image, applies the overlay
kubectl -n kestrel get pods,svc,hpa,pdb -o wide
kubectl -n kestrel rollout status deployment/kestrel-dashboard
```

`make k8s-up` performs three steps:

1. `scripts/create-secrets.sh hybrid` converts `.env` into a Kustomize `secrets.env` with the
   database/Redis URLs pointing at `host.minikube.internal`.
2. `docker build …` then `minikube image load …` makes the image visible to the node without a
   registry. This works with both the Docker and containerd runtimes (`minikube docker-env` is
   experimental under containerd).
3. `kubectl apply -k deploy/kubernetes/overlays/hybrid`.

Access:

- NodePort: `http://$(minikube ip):30080`
- Ingress: add `$(minikube ip) kestrel.local` to `/etc/hosts`, then <http://kestrel.local>
  (`minikube addons enable ingress` must be active).
- Port-forward alternative: `kubectl -n kestrel port-forward svc/kestrel-dashboard 8080:80`

### 2.4 Verify the hybrid wiring

```bash
kubectl -n kestrel exec deploy/kestrel-dashboard -- \
  python -c "import socket; print(socket.gethostbyname('host.minikube.internal'))"
kubectl -n kestrel logs deploy/kestrel-dashboard --tail=50
kubectl -n kestrel exec deploy/kestrel-dashboard -- \
  python -c "from app.config import settings; print(settings.database_url.split('@')[-1])"
```

The logs should show a successful bootstrap (or “already in progress/completed”) and no repeated
connection errors. If the indexer is not part of the demo, expect a warning every 45 seconds; that is
intentional and non-fatal.

### 2.5 Demonstrate scaling and self-healing

```bash
kubectl -n kestrel get hpa
kubectl -n kestrel scale deployment/kestrel-dashboard --replicas=4
kubectl -n kestrel get pods -l app.kubernetes.io/name=kestrel-dashboard
kubectl -n kestrel delete pod -l app.kubernetes.io/name=kestrel-dashboard --wait=false
kubectl -n kestrel get pods -w
```

Load for the HPA (optional):

```bash
kubectl -n kestrel run load --rm -it --image=busybox:1.36 --restart=Never -- \
  sh -c 'while true; do wget -q -O- http://kestrel-dashboard/healthz; done'
```

The PDB (`minAvailable: 1`) keeps the Service available during a node drain.

### 2.6 Teardown

```bash
make k8s-down
minikube stop            # or: minikube delete
make down-wazuh
```

---

## 3. Stage 3 — Kubernetes standalone

Same overlay pattern, but PostgreSQL and Redis run in-cluster and Wazuh polling is disabled.

```bash
minikube start --driver=docker --cpus=2 --memory=3072 --addons=ingress,metrics-server
make k8s-standalone
kubectl -n kestrel get pods,pvc
```

Differences from hybrid:

- `secrets.env` points at `kestrel-postgres` and `kestrel-redis`.
- `KESTREL_INDEXER_URL` is empty, so the poll task is not started.
- The demo seed still creates 424 events and the full rule set.

This model proves the app is portable; it is not the recommended production shape because the
dashboard, database and cache share the same node.

`kubectl apply -k` does not prune resources from the other overlay. Switch models cleanly:

```bash
make k8s-down            # namespace delete removes pods, PVCs and both data tiers
make k8s-standalone      # or make k8s-up
```

---

## 4. Stage 1 — Native VM (systemd + Nginx + native PostgreSQL)

Run on `kestrel-server` as root:

```bash
cd /vagrant
sudo ./deploy/vm/install.sh
```

The installer:

1. Installs Python, PostgreSQL, Nginx and build prerequisites.
2. Creates the `kestrel` system user and `/opt/kestrel/dashboard`.
3. Builds a virtualenv and installs pinned requirements.
4. Creates the `kestrel` database role and database, enables `pg_trgm`.
5. Writes `/etc/kestrel/kestrel.env` (root:kestrel 0640) with generated secrets and prints the
   administrator/analyst passwords and ingest key.
6. Installs `kestrel-dashboard.service` with a hardened systemd sandbox and starts it on
   `127.0.0.1:8000`.
7. Installs the Nginx site, removes the default site, validates and reloads.

Verify:

```bash
systemctl status kestrel-dashboard --no-pager
journalctl -u kestrel-dashboard -n 50 --no-pager
curl -fsS http://127.0.0.1/healthz
curl -fsS -o /dev/null -w '%{http_code}\n' http://192.168.56.20/login
sudo -u postgres psql -d kestrel -c 'select count(*) from alerts;'
```

### 4.1 Native Wazuh (optional, for a fully native Stage 1)

The dashboard already works without Wazuh. For a complete VM-only stack, install the official
packages on the same host:

```bash
# Official Wazuh 4.x apt repository (see documentation.wazuh.com for the current guide)
curl -sO https://packages.wazuh.com/4.x/apt/key.gpg
sudo install -o root -g root -m 0644 key.gpg /usr/share/keyrings/wazuh.gpg
echo "deb [signed-by=/usr/share/keyrings/wazuh.gpg] https://packages.wazuh.com/4.x/apt/ stable main" \
  | sudo tee /etc/apt/sources.list.d/wazuh.list
sudo apt update

# All-in-one on one host (4.x): indexer + manager + dashboard
sudo apt install -y wazuh-indexer wazuh-manager wazuh-dashboard
```

Then:

- Copy `deploy/wazuh/custom/decoders/*.xml` to `/var/ossec/etc/decoders/`.
- Copy `deploy/wazuh/custom/rules/*.xml` to `/var/ossec/etc/rules/`.
- Set `KESTREL_INDEXER_URL=https://127.0.0.1:9200` in `/etc/kestrel/kestrel.env` (already the
  default in `deploy/vm/kestrel.env.example`) and restart the dashboard.
- Keep the native Wazuh dashboard on 443 and Kestrel on 80, or reverse-proxy both through Nginx
  under different server names.

The native path uses more memory than Compose; 6 GB is the practical minimum with the indexer.

### 4.2 Client VM against a native manager

```bash
cd /vagrant
sudo ./deploy/client/install-agent.sh 192.168.56.20 kestrel-client
sudo /var/ossec/bin/agent_control -l        # on the server
```

---

## 5. Verification checklist

| Check | Command | Expected |
|---|---|---|
| Liveness | `curl -fsS localhost:8080/healthz` | `{"status":"ok",...}` |
| Readiness | `curl -fsS localhost:8080/readyz` | database `ok` |
| UI login | `make smoke` | `PASS (16 checks)` |
| Ingest auth | `curl -o /dev/null -w '%{http_code}' -X POST .../ingest` | `401` without key |
| Tenant isolation | two users in different tenants | one cannot open the other's alert id (404) |
| Metrics | `curl -s localhost:8080/metrics \| grep kestrel_` | counters present |
| Wazuh indexer | `curl -sk -u admin:$WAZUH_INDEXER_PASSWORD https://localhost:9200/_cluster/health` | `"status":"green"` or `yellow` |
| Agent enrolled | `docker compose exec wazuh.manager /var/ossec/bin/agent_control -l` | `kestrel-client` active |
| Pods | `kubectl -n kestrel get pods` | 2 dashboard pods Running |
| HPA | `kubectl -n kestrel get hpa` | targets shown, 2/4 replicas |
| Backup | `make backup` | gzip file under `backups/` |

## 6. Troubleshooting

| Symptom | Likely cause | Fix |
|---|---|---|
| `POSTGRES_PASSWORD is required` | `.env` missing or empty | `make bootstrap` |
| Dashboard restarts, `readyz` 503 | wrong DB URL or PostgreSQL still starting | `docker compose logs postgres`; wait for health |
| Login returns 403 | stale CSRF token after a restart with a new secret | clear cookies; keep `KESTREL_SECRET_KEY` stable |
| Login returns 429 | login rate limit (12 per 5 min per address) | wait, or restart the app to reset the in-memory limiter |
| `Cross-origin request blocked` | `KESTREL_PUBLIC_ORIGIN` does not match the browser origin | set it to the URL actually used |
| Indexer `certificate verify failed` | lab self-signed certificate | `KESTREL_INDEXER_VERIFY_TLS=false` (lab only) |
| Indexer 401 | `internal_users.yml` hash does not match the env password | keep the demo `SecretPassword` or rotate both together |
| `host.minikube.internal` unreachable | VM firewall or service not published | open 5432/6379/9200 on the host-only interface |
| Pods `ImagePullBackOff` | image built in the host daemon, not minikube | `make k8s-build`, keep `imagePullPolicy: IfNotPresent` |
| Ingress 404 | ingress addon not enabled or hosts file missing | `minikube addons enable ingress`; add `kestrel.local` |
| `/metrics` 403 through Nginx | ACL only allows private ranges | scrape from the VM or add the scraper CIDR |
| Wazuh agent not enrolled | 1514/1515 blocked or wrong manager IP | `nc -vz 192.168.56.20 1514`; check `ossec.log` |
| `wazuh-apid ... Insecure user password` | API password lacks upper/lower/digit/symbol | use a compliant `WAZUH_API_PASSWORD` (e.g. `Wazuh!` + random) and recreate the manager |
| `wazuh-apid` killed after `docker compose restart` | rapid restart races the s6 supervisor | `docker compose --profile wazuh up -d --force-recreate wazuh.manager` |
| No Wazuh alerts in Kestrel | poll interval or tenant field | press **Settings → Sync**; check `data.tenant` in a raw document |
| Native Wazuh UI has no API connection | stale or read-only `wazuh.yml` | recreate with `make up-wazuh-ui`; the entrypoint writes the API entry into the writable volume |
| Demo shows duplicate alerts | database seeded twice before the advisory lock | `docker compose down -v` and start once |

## 7. Cleanup

```bash
make down-wazuh
make k8s-down
minikube delete
docker compose down -v
sudo systemctl disable --now kestrel-dashboard nginx postgresql   # Stage 1 only
```

Never delete `.env` until you have recorded the credentials you need; the database hashes cannot be
reversed.
