# Kestrel SOC

**Signal over noise.** A small, self-hosted security-operations service that ingests synthetic
endpoint telemetry, evaluates detection rules, and gives an analyst one pane of glass for triage —
deployed four different ways for CET322 *One Service, Four Ways*.

<p align="center">
  <img src="dashboard/app/static/img/logo.svg" alt="Kestrel SOC logo" width="96">
</p>

<p align="center">
  <a href="docs/screenshots/02-overview.png"><img src="docs/screenshots/02-overview.png" alt="Kestrel SOC overview" width="880"></a>
</p>

---

## What it is

Kestrel is a **multi-tenant SOC alert dashboard** built with FastAPI, Jinja2 and vanilla
JavaScript. A Wazuh agent on the client VM forwards endpoint logs to a Wazuh manager; the manager
writes alerts to the Wazuh indexer; Kestrel polls the indexer **read-only** and materialises alerts
into PostgreSQL, where analysts record triage decisions. A second, independent detection engine
evaluates events posted to the ingestion API, so the service can be demonstrated without Wazuh and
can replay historical data deterministically.

Everything is offline-first: no CDN, no external fonts, no telemetry leaving the lab.

| | |
|---|---|
| **Brand** | Kestrel SOC — *Signal over noise* |
| **Stack** | Python 3.12 · FastAPI · Jinja2 · SQLAlchemy 2 · PostgreSQL 16 · Redis 7 · Nginx · Wazuh 4.14.4 |
| **Runtime targets** | Native VM · Docker Compose · Kubernetes (minikube) · Hybrid |
| **Data** | Synthetic only — RFC 5737 / RFC 3849 documentation ranges |
| **Scale unit** | 2 dashboard replicas minimum, HPA to 4, stateless pods |
| **Tests** | 16 pytest cases; ruff clean; CI builds the image and validates manifests |

## Four deployment models, one artifact

The same container image and the same application code run in every stage. Only the surrounding
infrastructure changes.

| Stage | Model | Where the dashboard runs | Where the data layer runs | Command |
|---|---|---|---|---|
| 1 | **VM** | systemd on the server VM, Nginx in front | Native PostgreSQL + native Wazuh on the same VM | `sudo ./deploy/vm/install.sh` |
| 2 | **Containers** | Compose container behind Nginx | PostgreSQL + Redis containers; optional Wazuh tier | `make up` / `make up-wazuh` |
| 3 | **Kubernetes** | 2 replicas in minikube, NodePort + Ingress | PostgreSQL + Redis StatefulSets in-cluster | `make k8s-standalone` |
| 4 | **Hybrid** | 2 replicas in minikube | PostgreSQL, Redis, Wazuh indexer/manager on the VM | `make k8s-up` |

```
                           ┌─────────────────────────── server VM 192.168.56.20 ───────────────────────────┐
 client VM 192.168.56.10   │                                                                             │
┌───────────────────────┐  │  ┌───────────────┐    ┌────────────────┐    ┌──────────────────────────┐   │
│ wazuh-agent           │──┼─▶│ wazuh.manager │───▶│ wazuh.indexer  │◀───│ Kestrel dashboard pods   │   │
│ kestrel-demo-logger   │  │  │ 1514/1515     │    │ 9200 (TLS)     │    │ minikube · 2 replicas    │   │
└───────────────────────┘  │  └───────────────┘    └────────────────┘    └────────────┬─────────────┘   │
                           │                                                           │                 │
                           │  ┌───────────────┐    ┌────────────────┐                 │                 │
                           │  │ Nginx :80/443 │───▶│ dashboard :8000│◀────────────────┘                 │
                           │  └───────────────┘    └───────┬────────┘                                   │
                           │                               │                                            │
                           │                    ┌──────────┴──────────┐                                 │
                           │                    ▼                     ▼                                 │
                           │            ┌───────────────┐     ┌───────────────┐                         │
                           │            │ PostgreSQL 16 │     │ Redis 7       │                         │
                           │            │ triage store  │     │ cache / SSE   │                         │
                           │            └───────────────┘     └───────────────┘                         │
                           └─────────────────────────────────────────────────────────────────────────────┘
```

## Quick start (Stage 2, containers)

Requirements: Docker Engine 24+ with Compose v2, `make`, `openssl`, `curl`. 4 GB RAM free.

```bash
git clone <repository-url> kestrel-soc
cd kestrel-soc

make bootstrap        # generates .env with unique secrets (mode 600)
make up               # nginx + dashboard + PostgreSQL + Redis
make creds            # prints the generated logins and ingest key

open http://localhost:8080
```

`make bootstrap` refuses to overwrite an existing `.env`. Every generated password is unique to
your machine and `.env` is git-ignored. The demo seeds 424 synthetic events and 30–40 alerts across
five detection rules on first start.

### Add the Wazuh tier

```bash
make certs            # one-shot official certificate generator -> deploy/wazuh/config/certs
make up-wazuh         # adds wazuh.indexer (9200) + wazuh.manager (1514/1515/55000)
make up-wazuh-ui      # optional native Wazuh dashboard on https://localhost:5601
```

Generate synthetic activity against the ingestion API:

```bash
make demo             # 60 seconds of mixed benign + malicious batches
# or continuously:
python3 scripts/traffic_gen.py --key "$(grep '^KESTREL_BOOTSTRAP_API_KEY=' .env | cut -d= -f2-)" \
  --scenario mixed --rate 2 --duration 0
```

### Kubernetes (Stage 4, hybrid)

```bash
minikube start --driver=docker --cpus=2 --memory=3072 --addons=ingress,metrics-server
make k8s-up           # generates secrets.env, builds and loads the image, applies the overlay
kubectl -n kestrel get pods,svc,hpa

open http://$(minikube ip):30080
# or: echo "$(minikube ip) kestrel.local" | sudo tee -a /etc/hosts && open http://kestrel.local
```

The hybrid overlay reaches PostgreSQL, Redis and the Wazuh indexer on the VM through
`host.minikube.internal`. Start the VM data tier first (`make up`, optionally `make up-wazuh`).
For a self-contained cluster demo use `make k8s-standalone`, which adds in-cluster PostgreSQL and
Redis and disables Wazuh polling.

### Client VM (Wazuh agent)

```bash
sudo ./deploy/client/install-agent.sh 192.168.56.20 kestrel-client
```

This installs the official Wazuh agent, a hardened `ossec.conf`, and
`kestrel-demo-logger.service`, which writes one synthetic line every few seconds. The manager's
custom decoder and rules turn those lines into Wazuh alerts tagged with the tenant slug.

## Screens

| Login | Alert queue |
|---|---|
| ![Login](docs/screenshots/01-login.png) | ![Alerts](docs/screenshots/03-alerts.png) |
| **Alert detail / triage** | **Detection content** |
| ![Alert detail](docs/screenshots/04-alert-detail.png) | ![Detections](docs/screenshots/06-detections.png) |
| **Fleet** | **Settings and ingestion keys** |
| ![Agents](docs/screenshots/05-agents.png) | ![Settings](docs/screenshots/08-settings.png) |

## Detection content

Rules are declarative YAML (`dashboard/app/rules/kestrel-rules.yml`) and are evaluated by the
Python engine against tenant-scoped PostgreSQL state. Repeats coalesce into one alert with an
occurrence count and a cooldown window.

| ID | Detection | Severity | ATT&CK | Signal |
|---|---|---|---|---|
| KST-001 | Brute-force login burst | High | T1110 | 5+ failures from one source in 60 s |
| KST-002 | Successful login in quiet hours | Medium | T1078 | Success between 00:00 and 05:00 UTC |
| KST-003 | HTTP request spike | Medium | T1499 | 40+ requests from one source in 60 s |
| KST-004 | New source for an established user | Low | T1078 | First success from an unseen IP in 30 days |
| KST-005 | Privileged account login | High | T1078.003 | `root`, `admin`, `administrator`, `sudo` |

The Wazuh tier mirrors the same behaviours with local rules `100100–100140`, including frequency
rules and a quiet-hours rule. Both sources appear in the same queue and share one triage workflow.

## API

Session cookies for humans, bearer tokens for scripts, per-tenant API keys for ingestion.

```bash
KEY="$(grep '^KESTREL_BOOTSTRAP_API_KEY=' .env | cut -d= -f2-)"

# Ingest one event; the response includes any alerts it raised.
curl -sS -X POST http://localhost:8080/api/v1/ingest \
  -H "Content-Type: application/json" -H "X-API-Key: $KEY" \
  -d '{"event_type":"login_failed","username":"maya",
       "src_ip":"203.0.113.66","host":"kestrel-client"}'

# Query alerts (tenant-scoped automatically).
TOKEN=$(curl -sS -X POST http://localhost:8080/api/v1/auth/token \
  -H "Content-Type: application/json" \
  -d '{"email":"admin@kestrel.local","password":"..."}' | jq -r .access_token)
curl -sS http://localhost:8080/api/v1/alerts -H "Authorization: Bearer $TOKEN"

# Live stream (Server-Sent Events)
curl -N http://localhost:8080/api/v1/alerts/stream -H "Authorization: Bearer $TOKEN"
```

Interactive reference: <http://localhost:8080/api/docs>. Operational endpoints: `/healthz`,
`/readyz`, `/metrics` (Prometheus, restriced to private ranges by Nginx).

## Repository layout

```
dashboard/                 FastAPI application, templates, static assets, tests
  app/
    routes/                UI + JSON API
    rules/                 YAML detection content
    templates/             Jinja2 UI (offline, no CDN)
    static/                brand CSS/JS/SVG
  tests/                   16 pytest cases
deploy/
  compose/                 Nginx edge, PostgreSQL init
  wazuh/                   certificates, indexer/manager/dashboard config, custom rules
  vm/                      systemd unit, Nginx site, native installer
  client/                  agent ossec.conf, installer, demo workload unit
  kubernetes/              base + hybrid/standalone overlays (Kustomize)
scripts/                   bootstrap, creds, traffic generator, smoke, measure, backup
infra/vagrant/             two-VM VirtualBox lab
docs/                      architecture, hierarchy, runbook, security, measurements, demo script
```

## Quality gates

```bash
make test             # pytest + ruff
make lint             # ruff only
make smoke            # 16 HTTP checks against a running stack
make measure          # latency + container footprint -> docs/measurements-raw.md
make backup           # pg_dump of the triage store
```

CI (`.github/workflows/ci.yml`) runs the test suite, builds the image, boots it, and renders both
Kustomize overlays.

## Documentation

| Document | Contents |
|---|---|
| [Architecture](docs/01-architecture.md) | Components, data flow, design decisions, scaling |
| [Project hierarchy](docs/02-hierarchy.md) | Repository tree, request lifecycle, data model, roles |
| [Deployment runbook](docs/03-deployment-runbook.md) | Step-by-step for all four models, verification, teardown |
| [Security model](docs/04-security-model.md) | Threat model, controls, secrets, limitations |
| [Measurements](docs/05-measurements.md) | Method, latency, footprint, scaling observations |
| [Demo script](docs/06-demo-script.md) | 10-minute presentation with commands and talk track |
| [Report notes](docs/07-report-notes.md) | Requirement mapping, AI declaration, references |
| [Wazuh tier](deploy/wazuh/README.md) | Certificates, profiles, enrollment, password rotation |
| [Kubernetes](deploy/kubernetes/README.md) | Overlays, secrets, access, scaling demo |

## Course compliance

- **Tools:** VirtualBox, Ubuntu Server 22.04, Nginx, Docker/Compose, minikube/kubectl,
  PostgreSQL, Git/GitHub, VS Code, official Wazuh/PostgreSQL/Nginx/FastAPI documentation.
- **Data:** all events use `203.0.113.0/24`, `198.51.100.0/24`, `192.0.2.0/24` and
  `2001:db8::/32`. No real people, hosts, credentials or patient data.
- **Secrets:** generated locally by `make bootstrap`; never committed. `.env`, certificates,
  `secrets.env` and backups are git-ignored.
- **AI use:** declared in [docs/07-report-notes.md](docs/07-report-notes.md), including which parts
  were AI-assisted and how they were verified.

## License

MIT — see [LICENSE](LICENSE). Wazuh, PostgreSQL, Redis and Nginx retain their own licenses.
