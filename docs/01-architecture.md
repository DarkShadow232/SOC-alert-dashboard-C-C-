# Kestrel SOC — Architecture

> **Scope.** CET322 *One Service, Four Ways*. Two team-owned VirtualBox VMs, synthetic telemetry,
> one deployable service shown as VM, containers, Kubernetes and hybrid.

## 1. Problem and goals

A SOC analyst drowns in raw events but is accountable for a small number of decisions. Kestrel's job
is to turn endpoint telemetry into **tenant-isolated alerts with an auditable triage trail**, and to
demonstrate that the same service can be operated four ways without rewriting it.

Functional goals:

1. Ingest endpoint events from a Wazuh agent on a separate client VM.
2. Evaluate a small, explainable detection ruleset and raise severity-ranked alerts.
3. Give analysts a dashboard: queue, filters, detail, notes, status, assignee, audit trail.
4. Expose machine ingestion and query APIs with per-tenant credentials.
5. Run identically on a VM, in Compose, in Kubernetes and in a hybrid split.
6. Export health and Prometheus metrics; survive pod restarts and rolling updates.

Non-functional goals: offline operation, no committed secrets, synthetic data only, a two-replica
minimum, and a footprint that fits a 6 GB server VM.

## 2. Constraints that shaped the design

| Constraint | Consequence |
|---|---|
| Wazuh agents cannot write directly to the indexer | A **manager** is mandatory; it receives agent traffic on 1514/tcp, enriches and forwards alerts to the indexer on 9200/tcp. The original "indexer + dashboard only" sketch was corrected. |
| Two VMs, one 6 GB server | Indexer heap fixed at 512 MB; vulnerability feeds disabled (~1 GB saved); dashboard pods limited to 512 MiB. |
| Offline lab | No CDN. CSS, JS, SVG and fonts are local. No external identity provider. |
| Course rule: synthetic data only | Producers use RFC 5737/3849 ranges; the Wazuh demo line format is generated, not captured. |
| Must show four models | The app is stateless and configurable by environment variables; infrastructure concerns live under `deploy/`. |
| Assessment includes security | Tenant isolation, CSRF, rate limits, hashed keys, non-root containers, NetworkPolicy, audit log. |

## 3. Logical architecture

```mermaid
flowchart LR
  subgraph Client["Client VM 192.168.56.10"]
    A["wazuh-agent<br/>1514/tcp"]
    D["kestrel-demo-logger<br/>/var/log/kestrel/demo.log"]
    D --> A
  end

  subgraph Server["Server VM 192.168.56.20"]
    M["wazuh.manager<br/>1514 / 1515 / 55000"]
    I["wazuh.indexer<br/>9200 TLS"]
    F["Filebeat"]
    N["Nginx :80"]
    APP["Kestrel dashboard<br/>FastAPI :8000"]
    PG[("PostgreSQL 16<br/>triage store")]
    R[("Redis 7<br/>cache / fan-out")]
    A -->|"encrypted agent protocol"| M
    M --> F --> I
    N --> APP
    APP -->|"read-only poll<br/>wazuh-alerts-*"| I
    APP --> PG
    APP --> R
    APP -->|"manager API (optional)"| M
  end

  U["Analyst browser"] --> N
  P["Synthetic producer /<br/>client forwarder"] -->|"HTTPS + X-API-Key"| N
```

The dashboard never writes to Wazuh. It copies new alert documents into its own store, keyed by the
Wazuh `_id`, and joins them with triage state that Wazuh does not own.

## 4. Request paths

### 4.1 Human analyst

```mermaid
sequenceDiagram
  participant B as Browser
  participant N as Nginx
  participant A as FastAPI
  participant P as PostgreSQL
  B->>N: POST /login (email, password, Origin)
  N->>A: proxy + X-Forwarded-For
  A->>P: SELECT user by email
  A->>A: PBKDF2 verify, mint JWT (sub, tid, csrf)
  A-->>B: Set-Cookie HttpOnly; SameSite=Lax
  B->>N: GET /alerts
  N->>A: cookie
  A->>P: tenant-scoped query
  A-->>B: Jinja2 HTML
  B->>N: POST /alerts/{id}/triage + csrf_token
  A->>P: alert UPDATE + note + audit, one transaction
  A-->>B: 303 redirect
```

### 4.2 Machine ingestion

1. `POST /api/v1/ingest` with `X-API-Key`.
2. The key's SHA-256 digest is looked up; the owning tenant is derived from the key, never from the
   request body.
3. Rate limit: 600 events/minute per key + source address (Nginx adds a coarse 10 r/s guard).
4. The event is normalised (`failed_login` → `login_failed`, etc.) and persisted.
5. All enabled rules run against tenant-scoped state; matches create or coalesce alerts.
6. The response is `202` with the event id and any alerts that were created or updated.

### 4.3 Wazuh path

```mermaid
sequenceDiagram
  participant AG as Agent (client VM)
  participant M as Manager
  participant IDX as Indexer
  participant D as Dashboard
  participant PG as PostgreSQL
  AG->>M: demo.log lines / auth.log / FIM
  M->>M: decoder kestrel-demo -> data.*
  M->>M: rules 100100-100140
  M->>IDX: Filebeat, mutual TLS
  loop every KESTREL_INDEXER_POLL_SECONDS
    D->>IDX: POST /wazuh-alerts-*/_search (range, size 100)
    IDX-->>D: newest documents
    D->>PG: INSERT ... ON CONFLICT (wazuh_doc_id)
  end
```

Concurrency safety:

- A **PostgreSQL advisory lock** (`pg_try_advisory_lock`) ensures only one replica imports at a time.
- `alerts.wazuh_doc_id` is unique, so a retry after a crash is idempotent.
- The same lock serialises demo seeding at start-up, preventing duplicate synthetic timelines.

## 5. Components

| Component | Responsibility | Why this choice |
|---|---|---|
| **Nginx** | Single public origin, TLS termination point, gzip, coarse rate limit, metrics restriction | Matches the course tool list; keeps cookies and CSRF on one origin. |
| **Kestrel dashboard** | UI, JSON API, detection engine, tenant isolation, audit | One image for all four models; stateless for horizontal scale. |
| **PostgreSQL** | Users, tenants, events, alerts, notes, API keys, audit | Transactional triage state; advisory locks; `pg_trgm` for search. |
| **Redis** | Optional cache and cross-replica fan-out | Degrades gracefully when absent; no hard dependency. |
| **Wazuh manager** | Agent enrollment, decoding, local rules, Filebeat | Required ingestion point; also demonstrates custom decoders/rules. |
| **Wazuh indexer** | Alert storage and search (OpenSearch fork) | Official Wazuh data plane. Read-only for Kestrel. |
| **Synthetic producer** | Repeatable, safe event stream | Demo and load tests without real traffic. |

## 6. Deployment topologies

```mermaid
flowchart TB
  subgraph Stage1["Stage 1 — native VM"]
    s1n[Nginx] --> s1a[systemd dashboard] --> s1p[(PostgreSQL)]
    s1m[Wazuh packages] --> s1i[(Indexer)]
  end
  subgraph Stage2["Stage 2 — Compose"]
    s2n[Nginx container] --> s2a[dashboard container] --> s2p[(PostgreSQL container)]
    s2w[Wazuh containers] -. optional .-> s2a
  end
  subgraph Stage3["Stage 3 — Kubernetes standalone"]
    s3i[Ingress] --> s3a["2 dashboard pods"] --> s3p[(PostgreSQL StatefulSet)]
  end
  subgraph Stage4["Stage 4 — Hybrid"]
    s4i[Ingress] --> s4a["2 dashboard pods in minikube"] --> s4p[(PostgreSQL on VM)]
    s4a --> s4w[Wazuh on VM]
  end
```

| Concern | VM | Compose | Kubernetes | Hybrid |
|---|---|---|---|---|
| Process isolation | systemd | containers | pods | pods + containers |
| Scaling | vertical / `--workers` | `docker compose up --scale` | HPA 2→4 | HPA 2→4 |
| Data location | local disk | named volumes | PVC (standalone) | VM volumes |
| Network | host ports | bridge network | NodePort/Ingress | NodePort + host gateway |
| Failure domain | one host | one host | pods spread | VM data tier is shared fate |

## 7. Key design decisions

| Decision | Alternative | Rationale |
|---|---|---|
| Poll the indexer instead of writing to it | Direct write from the app | Keeps the security boundary; Wazuh owns its indices; dedupe is explicit. |
| Materialise alerts in PostgreSQL | Query the indexer on every page | Triage state, joins, notes and audit are relational; the UI stays fast offline. |
| Two detection sources | Wazuh only | The app must be demonstrable before Wazuh boots and must support deterministic replay/tests. |
| JWT in an HttpOnly cookie | Server-side sessions | Stateless across replicas; CSRF token bound to the session claim. |
| Per-tenant API keys, hashed | Shared global key | Tenant isolation and revocation without redeploying producers. |
| One process per pod | Many workers per pod | Kubernetes is the scaling unit; the VM unit uses two uvicorn workers instead. This avoids memory oversubscription on 6 GB. |
| No CDN | Bundled assets | The lab network may be offline; CSP stays strict. |

## 8. Failure modes

| Failure | Behaviour |
|---|---|
| Indexer down | Dashboard serves local alerts; poll logs a warning and retries in 45 s. |
| PostgreSQL down | Readiness fails; `/readyz` returns 503; pods leave the Service. |
| Redis down | Cache calls fail open; the app continues uncached. |
| One dashboard replica dies | Service routes to the other; PDB keeps one available during drains. |
| Two replicas start together | Advisory lock serialises schema creation and seeding. |
| Agent offline | Agent row becomes stale after 15 minutes; alerts already ingested remain. |
| Duplicate Wazuh document | Unique `wazuh_doc_id` rejects the insert. |

## 9. Scaling model

- **Stateless web tier.** No in-process session state; sessions are signed tokens.
- **Shared detection state.** Rules query PostgreSQL, so any replica can evaluate any event.
- **SSE fan-out.** Each browser holds a stream to one replica; the stream polls `created_at`, so a
  reconnecting client still catches up. Redis is available for future pub/sub fan-out.
- **Bottlenecks measured:** PostgreSQL connections (pool 10 + overflow 20 per replica) and indexer
  polling. At two replicas the advisory lock means only one poll runs at a time, which is the
  intended behaviour.

## 10. Out of scope

Real incident-response automation, real identity federation, Wazuh cluster HA, cross-region
replication, billing, and long-term cold storage. These are listed as future work in the report.
