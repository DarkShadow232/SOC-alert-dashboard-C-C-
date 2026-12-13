# Kestrel SOC — Report notes

Support material for the written report and viva. Replace bracketed placeholders with team details,
and keep the AI-use and synthetic-data statements accurate for what you actually submit.

## 1. Suggested report structure

| Chapter | Content | Suggested length |
|---|---|---|
| 1. Introduction | Problem, SOC context, goals, scope, team roles | 1 page |
| 2. Requirements | Functional/non-functional, constraints, tool mandate | 1 page |
| 3. Architecture | Logical diagram, components, data flow, why a manager | 2–3 pages |
| 4. Implementation | Dashboard, detection engine, Wazuh content, data model | 3–4 pages |
| 5. Deployment models | VM, Compose, Kubernetes, hybrid; commands and screenshots | 3–4 pages |
| 6. Security | Threat model, controls, tenant isolation, residual risks | 2 pages |
| 7. Evaluation | Measurements, comparison, limitations | 2 pages |
| 8. Conclusion | Lessons, future work, AI declaration, references | 1 page |

Use the diagrams in `docs/01-architecture.md` (Mermaid renders on GitHub; export PNGs for Word/PDF).
Use the screenshots in `docs/screenshots/` and cite the synthetic-data statement.

## 2. Requirement traceability

| Requirement (course brief) | Where it is satisfied | Evidence |
|---|---|---|
| Two team-owned VMs | `infra/vagrant/Vagrantfile`, runbook §0 | `vagrant status`, host-only addresses |
| Client VM runs a Wazuh agent | `deploy/client/install-agent.sh`, `ossec.conf` | `agent_control -l` output |
| Server VM runs multiple containers | `docker-compose.yml` (nginx, dashboard, PostgreSQL, Redis, optional Wazuh) | `docker compose ps` |
| Server VM is a Kubernetes node | minikube Docker driver; `deploy/kubernetes/` | `kubectl get nodes`, pods |
| Nginx | `deploy/compose/nginx/kestrel.conf`, `deploy/vm/nginx-kestrel.conf` | port 8080/80 responses |
| Docker and Compose | `dashboard/Dockerfile`, `docker-compose.yml` | image build, healthy stack |
| minikube + kubectl | overlays, HPA, PDB, NetworkPolicy | `kubectl kustomize`, live rollout |
| PostgreSQL as data store | `dashboard/app/models.py`, `db.py` | schema, `pg_dump` backup |
| Git/GitHub | repository, CI workflow | commit history, green CI |
| VS Code | development environment | [screenshot / mention] |
| Official documentation | Wazuh, PostgreSQL, Nginx, FastAPI, Kubernetes | references below |
| Professional SOC design | rule catalogue, triage workflow, audit, ATT&CK | detections and audit screens |
| Brand name and identity | Kestrel SOC, logo, CSS, tagline | login and overview screenshots |
| Four deployment models | runbook stages 1–4, model table | screenshots and commands |
| Synthetic data only | generators on RFC 5737/3849 ranges | code + declaration §5 |
| No real secrets committed | `.gitignore`, `make bootstrap`, secret scan | `git status`, CI |
| AI use declared | §4 | this document |

## 3. Design decisions to defend

1. **Manager despite the brief mentioning indexer + dashboard.** Wazuh agents speak the agent
   protocol to a manager, not the indexer REST API. Without a manager there is no supported ingestion
   path, no decoding, and no local rules. The manager is a legitimate additional container and is
   shown in every topology.
2. **Two detection sources.** Wazuh handles endpoint rules and indexing; Kestrel's YAML engine makes
   the service demonstrable offline, testable deterministically, and able to ingest from any
   producer. Both land in one queue with a source badge.
3. **Read-only integration.** Polling avoids dual-write consistency problems and keeps Wazuh's
   security boundary intact. Materialising alerts in PostgreSQL is what enables triage, notes, audit
   and fast tenant-scoped pages.
4. **Stateless pods + shared state.** Sessions are signed tokens and detection state is in
   PostgreSQL, so replicas need no affinity. The advisory lock makes concurrent polling and seeding
   safe.
5. **Offline-first frontend.** No CDN, no external fonts, no build step. This is a requirement of the
   lab network and reduces supply-chain and CSP risk.
6. **The same image everywhere.** Deployment differences live in Compose/Kustomize/systemd, not in
   application code. This is the core claim of “one service, four ways”.

## 4. AI-use declaration (edit to match reality)

> **Declaration.** The team used an AI coding assistant during this project for: drafting the
> repository scaffold and documentation, proposing the FastAPI/Jinja2 structure, generating
> boilerplate for authentication, tests and deployment manifests, and reviewing configuration for
> consistency. All generated code was read, executed and tested by the team. The 16-case pytest
> suite, the ruff gate, the Compose smoke test and the Kubernetes render were run locally; failures
> found during those runs were fixed by the team. No measurement, screenshot or test result in this
> repository was fabricated by the assistant. The Wazuh configuration was adapted from the official
> 4.14 single-node reference and validated by starting the stack. The team is responsible for the
> final content and will disclose the same tools in the course submission form.

If the course requires a specific form, attach:

- Tool name/version and dates of use.
- Which artefacts were assisted (code, docs, tests, diagrams).
- How each was verified (tests, manual run, official docs).
- What was **not** AI-generated (e.g. your analysis, measurements, presentation).

## 5. Synthetic-data statement

> All telemetry in this project is synthetic. Source addresses are drawn from the IETF
> documentation ranges `203.0.113.0/24`, `198.51.100.0/24`, `192.0.2.0/24` and `2001:db8::/32`.
> Usernames (`maya`, `omar`, `sara`, `liam`, `noah`, `root`, `admin`) are fictional. Hostnames
> (`kestrel-client`, `kestrel-server`) belong to the team's VirtualBox guests. No real credentials,
> personal data, production logs or third-party systems were used. Detection rules and the demo
> generator are included so the experiment can be reproduced safely.

## 6. Evaluation talking points

- **Correctness:** rule tests assert thresholds, coalescing, quiet hours, new-source semantics and
  privileged logins; API tests assert tenant isolation and CSRF.
- **Performance:** low-tens-of-milliseconds pages, ~140 MiB core footprint, 213 MB image, 0 errors
  in a sequential ingest run. State the workstation caveat.
- **Operability:** health/readiness probes, graceful shutdown, PDB, HPA, advisory locks, backup
  script, audit trail.
- **Security:** tenant-scoped queries, hashed keys, PBKDF2, CSRF, CSP, rate limits, non-root and
  read-only containers, NetworkPolicy, documented residual risks.
- **Trade-offs:** hybrid shares fate with the VM data tier; standalone shares a node; the native VM
  is simplest but least elastic.

## 7. Known limitations and future work

1. Schema is created at boot; adopt Alembic migrations before evolving the schema.
2. Rate limits and sessions are per-process/in-memory; move to Redis for cluster-wide enforcement.
3. No MFA, password reset, email verification or token revocation list.
4. Single-node Wazuh indexer and manager; no cluster HA or snapshot repository.
5. The Wazuh demo password must be rotated; a dedicated read-only indexer role is not yet created.
6. No automated browser E2E suite in CI (screenshots were captured manually with Playwright).
7. No long-running soak test or p95/p99 latency under concurrent producers.
8. No real notification channel (email/Slack/webhook) for critical alerts.

Future work: case management, playbook automation, Sigma rule import, configurable retention and
partitioning, OpenTelemetry traces, SSO (OIDC), and multi-region indexer replication.

## 8. Evidence checklist for submission

- [ ] Repository URL with a clean history and green CI.
- [ ] `.env.example` (no real secrets) and a sanitized `docker compose config`.
- [ ] Screenshots: login, overview, queue, detail/triage, detections, agents, audit, settings, mobile.
- [ ] `kubectl -n kestrel get pods,svc,hpa,pdb` and `minikube status`.
- [ ] `docker compose ps` with healthy containers.
- [ ] Wazuh agent list and one alert document with `data.tenant`.
- [ ] `make smoke` output and pytest summary.
- [ ] `docs/measurements-raw.md` from the presentation machine.
- [ ] AI declaration and synthetic-data statement.
- [ ] Exported architecture diagrams (PNG/SVG) for the written report.

## 9. References

Official documentation used:

- Wazuh 4.x documentation — agent enrollment, manager configuration, decoders/rules, indexer TLS:
  <https://documentation.wazuh.com/current/>
- Wazuh single-node Docker deployment reference (adapted for 4.14.4).
- FastAPI — <https://fastapi.tiangolo.com/>
- Starlette templates — <https://www.starlette.io/templates/>
- SQLAlchemy 2.0 — <https://docs.sqlalchemy.org/en/20/>
- PostgreSQL 16 — <https://www.postgresql.org/docs/16/>
- Nginx — <https://nginx.org/en/docs/>
- Kubernetes — <https://kubernetes.io/docs/>; Kustomize — <https://kustomize.io/>
- minikube — <https://minikube.sigs.k8s.io/docs/>
- Docker Compose — <https://docs.docker.com/compose/>
- OWASP ASVS / Cheat Sheets — session management, CSRF, password storage:
  <https://cheatsheetseries.owasp.org/>
- MITRE ATT&CK — <https://attack.mitre.org/>
- RFC 5737 (IPv4 documentation ranges) and RFC 3849 (IPv6 documentation prefix).

## 10. Reflection prompts

- Which deployment model would you operate for a real 50-agent customer, and why?
- What broke first when you moved from Compose to Kubernetes? (Expect: image visibility, host
  networking, secret shape.)
- Which control would you add before exposing the service to the internet?
- What did the advisory lock teach you about stateless web tiers and shared state?
- Where did synthetic data make the demo easier, and where did it hide real-world messiness?
