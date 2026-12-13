# Kestrel SOC — Project hierarchy

This document makes the repository navigable: where each responsibility lives, how a request moves
through the code, what the data model is, and who is allowed to do what.

## 1. Repository tree

```
SOC-alert-dashboard-C-C-/
├── README.md                     entry point, quick start, screenshots
├── Makefile                      one-command workflows for all four models
├── VERSION                       image tag and application version (1.0.0)
├── LICENSE                       MIT + coursework note
├── .env.example                  every setting, with CHANGE_ME placeholders
├── docker-compose.yml            Stage 2 stack + optional Wazuh/demo profiles
│
├── dashboard/                    the deliverable service
│   ├── Dockerfile                python:3.12-slim, UID 10001, healthcheck
│   ├── requirements.txt          pinned runtime dependencies
│   ├── requirements-dev.txt      pytest, ruff
│   ├── pytest.ini / pyproject.toml
│   ├── app/
│   │   ├── main.py               FastAPI app, middleware, lifespan, probes
│   │   ├── config.py             pydantic-settings, env prefix KESTREL_
│   │   ├── db.py                 engine, session factory, init + bootstrap lock
│   │   ├── models.py             SQLAlchemy schema
│   │   ├── auth.py               PBKDF2, JWT cookies, API keys, RBAC, CSRF
│   │   ├── detection.py          YAML rule engine
│   │   ├── rules/kestrel-rules.yml
│   │   ├── indexer.py            read-only Wazuh client, normalisation, sync
│   │   ├── services.py           query helpers and serialisers
│   │   ├── seed.py               idempotent bootstrap + synthetic scenarios
│   │   ├── cache.py              optional Redis wrapper (fail-open)
│   │   ├── ratelimit.py          in-memory sliding window
│   │   ├── metrics.py            Prometheus counters/histograms
│   │   ├── web.py                Jinja env, filters, context helpers
│   │   ├── routes/
│   │   │   ├── ui.py             HTML pages and form actions
│   │   │   └── api.py            ingest, alerts, notes, status, SSE
│   │   ├── templates/            base, macros, 9 pages
│   │   └── static/               kestrel.css, app.js, logo.svg, favicon.svg
│   └── tests/                    detection, auth, API, UI/CSRF
│
├── deploy/
│   ├── compose/
│   │   ├── nginx/kestrel.conf    edge proxy, rate limits, SSE, /metrics ACL
│   │   └── postgres/init.sql     pg_trgm + UTC
│   ├── wazuh/
│   │   ├── certs.yml             nodes and SANs for the generator
│   │   ├── generate-certs.yml    one-shot official generator
│   │   ├── config/               indexer, manager, filebeat, dashboard, users
│   │   └── custom/               Kestrel decoder + rules 100100-100140
│   ├── vm/                       systemd unit, Nginx site, native installer
│   ├── client/                   ossec.conf, installer, workload unit, logrotate
│   └── kubernetes/
│       ├── base/                 namespace, SA, config, deployment, service,
│       │                         ingress, HPA, PDB, NetworkPolicy
│       ├── overlays/hybrid/      external VM data tier, 2 replicas
│       └── overlays/standalone/  in-cluster PostgreSQL + Redis
│
├── scripts/
│   ├── bootstrap.sh              generates .env (mode 600)
│   ├── creds.sh                  prints logins for the demo
│   ├── create-secrets.sh         .env -> Kustomize secrets.env
│   ├── traffic_gen.py            standard-library synthetic producer
│   ├── client_demo_logger.py     writes the Wazuh demo log format
│   ├── smoke-test.sh             16 HTTP checks
│   ├── measure.sh                latency, containers, inventory
│   ├── backup.sh                 pg_dump retention
│   └── rotate-wazuh-password.sh  bcrypt + securityadmin instructions
│
├── infra/vagrant/                two-VM VirtualBox lab + provisioning
├── docs/                         this documentation set + screenshots
└── .github/workflows/ci.yml      tests, image boot, Compose/Kustomize checks
```

## 2. Module responsibilities

| Module | Owns | Does **not** own |
|---|---|---|
| `main.py` | App wiring, security headers, origin guard, probes, metrics endpoint, indexer poll task | Business queries |
| `config.py` | Environment schema and defaults | Secret generation |
| `db.py` | Engine, sessions, schema creation, cross-replica bootstrap lock | Migrations (schema is additive at boot) |
| `models.py` | Tables, constraints, relationships | Serialisation |
| `auth.py` | Password hashing, JWT, CSRF, API key hashing, role checks, client IP | User lifecycle UI |
| `detection.py` | Rule loading, window queries, coalescing, ATT&CK metadata | Wazuh rule files |
| `indexer.py` | Indexer HTTP client, document normalisation, idempotent import | Triage state |
| `services.py` | List/filter/paginate queries, KPI aggregation, dict converters | HTTP concerns |
| `seed.py` | Bootstrap tenant/users/key, synthetic timeline, agent upsert | Runtime detection |
| `routes/ui.py` | Pages, forms, redirects, audit writes | JSON contracts |
| `routes/api.py` | Ingestion, bearer login, alert JSON, SSE, status | HTML rendering |
| `web.py` | Jinja environment, filters (`dt`, `ago`, `number`, `severity_label`), base context | Page data |

## 3. Data model

```mermaid
erDiagram
  TENANT ||--o{ USER : has
  TENANT ||--o{ AGENT : monitors
  TENANT ||--o{ EVENT : receives
  TENANT ||--o{ ALERT : raises
  TENANT ||--o{ APIKEY : issues
  TENANT ||--o{ AUDITLOG : records
  EVENT ||--o{ ALERT : triggers
  ALERT ||--o{ ALERTNOTE : documents
  USER ||--o{ ALERTNOTE : authors
  USER ||--o{ ALERT : assigned
  USER ||--o{ AUDITLOG : acts

  TENANT {
    string id PK
    string slug UK
    string name
    string plan
    int retention_days
  }
  USER {
    string id PK
    string tenant_id FK
    string email UK
    string name
    string role "admin|analyst|viewer"
    string password_hash
    bool is_active
    datetime last_login_at
  }
  EVENT {
    string id PK
    string tenant_id FK
    datetime ts
    string event_type
    string username
    string src_ip
    string host
    string source
    json raw
  }
  ALERT {
    string id PK
    string tenant_id FK
    string event_id FK
    string wazuh_doc_id UK
    string source "kestrel|wazuh"
    string rule_id
    string severity
    int level
    string status "open|acknowledged|closed"
    string src_ip
    string username
    string host
    string assignee_id FK
    json mitre
    int occurrences
    datetime ts
    datetime last_seen
  }
  ALERTNOTE {
    string id PK
    string alert_id FK
    string tenant_id FK
    string user_id FK
    string author
    text body
  }
  APIKEY {
    string id PK
    string tenant_id FK
    string name
    string prefix
    string key_hash UK
    datetime last_used_at
    datetime revoked_at
  }
  AUDITLOG {
    string id PK
    string tenant_id FK
    string user_id FK
    string actor
    string action
    string target
    string detail
    string ip
  }
```

Notes:

- Every tenant-owned table carries `tenant_id`; every query filters on it. There is no super-tenant
  view in the UI.
- `alerts.wazuh_doc_id` is nullable for Kestrel-native alerts and unique for imported documents.
- Timestamps are stored naive UTC (`datetime.now(UTC).replace(tzinfo=None)`) to behave identically
  on SQLite and PostgreSQL; formatting converts back to UTC.

## 4. Page and endpoint map

| Method | Path | Access | Purpose |
|---|---|---|---|
| GET | `/login` | anonymous | Sign-in form |
| POST | `/login` | anonymous + rate limit | Verify password, set cookie |
| POST | `/logout` | any session | Clear cookie, audit |
| GET | `/` | session | Overview KPIs, timeline, top sources, fleet |
| GET | `/alerts` | session | Filter by severity/status/source/text, paginate |
| GET | `/alerts/{id}` | session | Detail, timeline, related alerts, triage form |
| POST | `/alerts/{id}/triage` | analyst/admin + CSRF | Status, assignee, note, audit |
| GET | `/agents` | session | Wazuh agent inventory and enrollment commands |
| GET | `/detections` | session | Rule catalogue, ATT&CK coverage |
| GET | `/audit` | session | Last 100 tenant audit entries |
| GET | `/settings` | session | Workspace, members, API keys, integrations |
| POST | `/settings/keys` | admin + CSRF | Create key (shown once) |
| POST | `/settings/keys/{id}/revoke` | admin + CSRF | Revoke key |
| POST | `/settings/users` | admin + CSRF | Create member, temporary password |
| POST | `/settings/sync` | admin + CSRF | Poll Wazuh now |
| POST | `/api/v1/ingest` | tenant API key | Accept one event |
| POST | `/api/v1/auth/token` | credentials | Bearer token |
| GET | `/api/v1/me` | bearer/session | Identity and tenant |
| GET | `/api/v1/alerts` | bearer/session | Filtered, paginated JSON |
| GET | `/api/v1/alerts/{id}` | bearer/session | Alert + notes |
| PATCH | `/api/v1/alerts/{id}` | analyst + CSRF/bearer | Status/assignee |
| POST | `/api/v1/alerts/{id}/notes` | analyst + CSRF/bearer | Append note |
| GET | `/api/v1/alerts/stream` | bearer/session | SSE live alerts |
| GET | `/api/v1/agents` | bearer/session | Fleet |
| GET | `/api/v1/stats/overview` | bearer/session | KPIs for 1–168 h |
| GET | `/api/v1/rules` | bearer/session | Detection catalogue |
| GET | `/api/v1/usage` | bearer/session | 30-day tenant usage |
| POST | `/api/v1/sync/wazuh` | admin | Manual indexer sync |
| GET | `/api/v1/status` | bearer/session | Dependency status |
| GET | `/healthz` `/readyz` `/metrics` | health/Prometheus | Operations |

## 5. Roles

| Capability | Viewer | Analyst | Admin |
|---|:--:|:--:|:--:|
| Read overview, alerts, agents, detections, audit | ✓ | ✓ | ✓ |
| Read settings and members | ✓ | ✓ | ✓ |
| Change alert status / assignee | — | ✓ | ✓ |
| Add investigation note | — | ✓ | ✓ |
| Create / revoke API keys | — | — | ✓ |
| Create members | — | — | ✓ |
| Trigger Wazuh sync | — | — | ✓ |

Enforcement happens in `auth.require_role`, which returns a dependency other routes cannot bypass.
The UI additionally hides controls the role cannot use, but hiding is never the only control.

## 6. Request lifecycle in code

1. **Middleware** (`main.observability_and_guard`) assigns a request id, blocks cross-origin unsafe
   requests, times the call, records Prometheus metrics, and adds CSP, nosniff, frame and referrer
   headers.
2. **Dependency** `require_user` decodes the JWT cookie, loads the user and the tenant, and rejects
   inactive accounts.
3. **Route** calls a `services` helper with `user.tenant_id`. Helpers never accept a tenant from the
   request body or query string.
4. **Template** receives a context from `web.base_context` plus page-specific keys. Macros render
   severity, status, source, tables, donuts, sparklines and pagination.
5. **Mutation** validates CSRF (`require_csrf`), writes the domain row and an `AuditLog` in the same
   transaction, then redirects with `303`.

## 7. Rule file shape

```yaml
rules:
  - id: KST-001
    name: Brute-force login burst
    type: failed_logins
    severity: high
    mitre: ["T1110"]
    window_seconds: 60
    threshold: 5
    cooldown_seconds: 300
    description: ...
    recommendation: ...
```

Types implemented: `failed_logins`, `unusual_hour`, `request_spike`, `new_source`,
`privileged_login`. Adding a rule is a YAML edit plus, for a new type, one branch in
`detection._condition` and one entry in `rule_summary`. The catalogue is exposed at `/detections` and
`/api/v1/rules` so the UI never drifts from the file.

## 8. Wazuh content hierarchy

| Layer | File | Purpose |
|---|---|---|
| Client policy | `deploy/client/ossec.conf` | Manager address, log files, FIM, SCA, labels |
| Decoder | `deploy/wazuh/custom/decoders/kestrel-demo.xml` | Parses the demo line into `data.tenant/event/user/srcip/host` |
| Rules | `deploy/wazuh/custom/rules/kestrel-demo.xml` | IDs 100100–100140, frequency and quiet-hour logic |
| Manager | `deploy/wazuh/config/wazuh_cluster/wazuh_manager.conf` | Single-node lab, feeds disabled, Filebeat output |
| Indexer | `.../wazuh_indexer/wazuh.indexer.yml` | Single node, TLS, one-node discovery |
| Users | `.../wazuh_indexer/internal_users.yml` | Demo hashes; rotate before public demos |
