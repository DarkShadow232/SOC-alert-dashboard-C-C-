# Kestrel SOC — Measurements

> These numbers are from the development workstation used to build the project, not from a
> contention-free lab VM. They are useful for **relative** comparison and for proving the service is
> lightweight; absolute values on a 2 vCPU / 6 GB VirtualBox guest will be higher. Re-run
> `make measure` on the presentation machine and replace the tables.

## 1. Method

- Stack: the Stage 2 Compose deployment (`make up`) with the seeded synthetic data.
- Client: `curl` on the same host, loopback through Nginx, sequential requests.
- Latency includes Nginx, the application, and PostgreSQL. Login is reused for authenticated pages
  through a cookie jar.
- Samples: 15–20 per endpoint, warm process, no concurrent load.
- Ingest: `scripts/traffic_gen.py --scenario benign --rate 20 --duration 10`, one event per request,
  each request running the full detection engine.
- Inventory: `docker stats --no-stream` immediately after the run.
- Environment: 12th Gen Intel i5-12600HX, 16 CPU threads, 27 GiB RAM, Linux 7.2, Docker 29.10,
  Python 3.14 runtime for the local venv; the image uses Python 3.12.

Reproduce:

```bash
make up
make smoke
make measure                 # writes docs/measurements-raw.md
```

## 2. HTTP latency (Compose, loopback)

| Endpoint | What it exercises | Samples | Mean |
|---|---|---:|---:|
| `GET /healthz` | process only | 20 | **2.5 ms** |
| `GET /login` | Jinja template, no DB | 15 | **4.2 ms** |
| `GET /` | 24 h KPIs, timeline, top sources, fleet, recent alerts | 15 | **12.8 ms** |
| `GET /alerts` | filtered list + counts + pagination | 15 | **12.4 ms** |
| `GET /api/v1/alerts` | same query, JSON serialisation | 15 | **12.8 ms** |

Interpretation: the overview and queue stay comfortably under a 100 ms interaction budget on a
single host. The difference between `/alerts` and the JSON API is template rendering. There is no
indexer round-trip on these paths; Wazuh data is materialised locally.

> SQLite fallback (development/tests) shows similar page latency at this data volume, but PostgreSQL
> is the measured deployment target because of advisory locks, concurrency and `pg_trgm`.

## 3. Ingestion throughput

| Metric | Result |
|---|---|
| Requests attempted | 139 in 10 s |
| Accepted events | 139 |
| Errors | 0 |
| Effective throughput | **13.8 events/s** (single producer, sequential) |
| Alerts raised by those events | 43 (the benign scenario intentionally includes new-source and quiet-hour logins) |

The producer is sequential and waits for each response, so this measures end-to-end request latency
under detection load, not the maximum possible ingest rate. The application-side limit is 600
events/min per key + address (~10/s), and Nginx allows 10 r/s with a burst of 40; 13.8/s was reached
because the limiter is keyed per address and the burst allowance absorbed part of the run. For a
higher sustained rate, batch producers or multiple keys/tenants are required — a deliberate abuse
control.

## 4. Footprint (Compose)

| Container | CPU | Memory | Share of host |
|---|---:|---:|---:|
| `kestrel-dashboard` | 0.15% | 83.2 MiB | 0.30% |
| `kestrel-postgres` | 0.06% | 33.4 MiB | 0.12% |
| `kestrel-redis` | 0.99% | 7.9 MiB | 0.03% |
| `kestrel-nginx` | 0.00% | 13.5 MiB | 0.05% |
| **Core total** | ~1.2% | **~138 MiB** | **~0.5%** |

Image: `kestrel/soc-dashboard:1.0.0`, **213 MB** (Python 3.12-slim + pinned wheels).

The optional Wazuh tier dominates the resource budget: the indexer is configured with a 512 MB heap
and measured **~1.0 GiB RSS**; the manager measured **~0.4–0.5 GiB** and the optional native Wazuh
UI **~180 MiB**. Together they need ~1.6 GB, which is why the VM is sized at 6 GB and why the
dashboard requests are modest.

## 5. Kubernetes observations

After `make k8s-up` (minikube, Docker driver, 2 vCPU / 3 GB):

| Observation | Result |
|---|---|
| Pods | 2/2 `kestrel-dashboard` Running, spread by topology constraint |
| Startup | both pods ready within one rolling window; `startupProbe` allows 60 s |
| Service | NodePort 30080 and Ingress `kestrel.local` both reach the same pods |
| HPA | min 2, max 4, 70% CPU target; steady state **3%/70%** after metrics-server warm-up |
| PDB | `minAvailable: 1`; a voluntary disruption leaves one pod serving |
| Database | external PostgreSQL on the VM via `host.minikube.internal:5432` (hybrid) |
| Duplicate import | advisory lock + unique `wazuh_doc_id`; only one replica polls at a time |
| Pod footprint | ~70–84 MiB RSS and 38–55m CPU each at idle with seeded data |
| Manual scale | `--replicas=4` reached **4/4 Ready** in about 12 s, then the HPA returned to 2 |

Measured live values (hybrid overlay, minikube Docker driver, 2 vCPU / 3 GB):

```text
NAME                REFERENCE                      TARGETS       MINPODS MAXPODS REPLICAS
kestrel-dashboard   Deployment/kestrel-dashboard   cpu: 3%/70%   2       4       2

NAME                                  CPU(cores)   MEMORY(bytes)
kestrel-dashboard-57447d4889-56k5s    38m          80Mi
kestrel-dashboard-57447d4889-nxfs8    55m          81Mi
```

`metrics-server` needs 60–90 seconds after start before the HPA leaves `cpu: <unknown>`; until then
it logs `FailedGetResourceMetric`. This is a warm-up, not a misconfiguration.

Fill in the live values on the presentation machine:

```bash
kubectl -n kestrel top pods
kubectl -n kestrel get hpa
kubectl -n kestrel get pods -o wide
```

## 6. Cross-model comparison

The models run the same code; the differences are operational.

| Dimension | VM (systemd) | Compose | Kubernetes standalone | Hybrid |
|---|---|---|---|---|
| Deploy time (warm) | ~2 min installer | ~40 s build + 10 s start | ~2 min build + 60 s rollout | ~2 min build + 60 s rollout |
| Isolation | systemd sandbox | containers | pods + namespaces | pods + containers |
| Scaling | edit `--workers`, vertical | `--scale dashboard=N` | HPA 2→4 | HPA 2→4 |
| Rolling update | `systemctl restart` (brief downtime) | recreate | `maxUnavailable: 0` | `maxUnavailable: 0` |
| Self-healing | systemd restart | restart policy | ReplicaSet + probes | ReplicaSet + probes |
| Data locality | local disk | named volumes | PVC | VM volumes |
| Failure blast radius | whole host | whole host | node/pod | VM data tier shared |
| Operational complexity | low | low | medium | high |
| Best for | single-box demo | repeatable demo | portability proof | target architecture |

## 7. What the numbers do and do not prove

**Supported by the data**

- The core service is small: ~140 MiB and under 2% CPU at idle with seeded data.
- Interactive pages are in the low tens of milliseconds on a warm host.
- The detection engine keeps up with a sequential producer at the configured abuse limits.
- Two replicas can run safely against one database because of the advisory lock and unique index.

**Not measured / limitations**

- No concurrent browser or multi-producer load test; no p95/p99.
- No long-running soak or memory-leak test.
- No indexer polling benchmark under a large `wazuh-alerts-*` volume.
- No Wazuh end-to-end latency measurement (agent → manager → indexer → dashboard), because the
  Wazuh tier is optional and boot time varies.
- Host is a workstation, not the target VM; Docker Desktop-style networking differs from VirtualBox
  host-only networking.
- The in-memory rate limiter is per replica, so horizontal scaling changes the effective limit.

## 8. Suggested report framing

Use the latency table as evidence of a **thin, stateless web tier**; use the footprint table to
justify the 6 GB VM; use the cross-model table to argue that the *architecture*, not the code,
changes between deployment models. State the workstation caveat explicitly — examiners reward
measurement honesty more than impressive but unreproducible numbers.
