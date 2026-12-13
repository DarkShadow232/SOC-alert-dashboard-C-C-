# Kestrel SOC — Demonstration script

Target length: **10–12 minutes**, plus questions. The goal is to show one service behaving the same
way under four deployment models, with security and measurement evidence — not to tour every page.

## Pre-flight (5 minutes before)

```bash
cd /vagrant
make ps                 # core stack healthy
make smoke              # PASS (16 checks)
make creds              # keep this terminal off-screen
```

Browser tabs, in order:

1. `http://localhost:8080/` — signed in as admin, dark theme.
2. `http://localhost:8080/alerts` — queue.
3. Terminal A — for `curl` ingestion and `docker compose`/`kubectl`.
4. Terminal B — `make creds` values, not projected.
5. Slides with the architecture and the four-model table.

If the Wazuh path is in scope:

```bash
make up-wazuh
docker compose --profile wazuh ps
docker compose exec wazuh.manager /var/ossec/bin/agent_control -l
```

If minikube is in scope:

```bash
make k8s-up
kubectl -n kestrel get pods,hpa
```

Have a fallback: screenshots in `docs/screenshots/` plus `docker compose logs`. Never debug live for
more than 30 seconds; narrate the expected behaviour and move on.

---

## 1. Hook — 45 seconds

> “A SOC does not suffer from a lack of logs; it suffers from a lack of decisions. Kestrel is a small
> multi-tenant SOC service that turns endpoint telemetry into a triage queue. The same artefact runs
> as a native VM service, in Compose, in Kubernetes, and in a hybrid split. Signal over noise.”

Show the overview (tab 1). Point at the four KPIs, then the signal path card at the bottom:

> “Client VM agent → manager → indexer → dashboard pods → PostgreSQL. The dashboard never writes to
> Wazuh; it reads alerts and owns the triage state.”

## 2. Overview — 1 minute

- Point at **Open alerts**, **Critical & high**, **Events evaluated**, **Agents online**.
- Point at the **Alert activity** sparkline and the **Severity mix** donut: most volume is low
  severity; only two items need escalation.
- Point at **Top talkers**: `203.0.113.90` is the request spike, `203.0.113.66` the brute force.
- Point at **Fleet**: client and server agents, last seen.

Say: “The numbers are computed server-side from tenant-scoped SQL, not from a JavaScript array.”

## 3. Triage workflow — 2 minutes

Go to **Alerts** (tab 2).

1. Click the **High** chip. The count updates from the database.
2. Open the brute-force alert.
3. Read the detection summary and recommended response.
4. Set **Status: Acknowledged**, assign to the analyst, add a note:
   *“Synthetic burst confirmed on TEST-NET range; source contained in lab.”*
5. Save. The timeline gains the note and the status entry.
6. Return to the queue; the row now shows **Acknowledged**.

Say: “Every mutation checks the role, checks the CSRF token, writes the note and the audit entry in
one transaction. A viewer calling the endpoint directly gets 403; an analyst in another tenant gets
404, so ids cannot be enumerated.”

Open **Audit** briefly to show the entries.

## 4. Detection content — 1 minute

Go to **Detections**.

- Five YAML rules, each with severity, ATT&CK technique, threshold, window and recommendation.
- KST-001 brute force, KST-002 quiet hours, KST-003 request spike, KST-004 new source, KST-005
  privileged login.
- “Rules are content, not code: a SOC engineer edits YAML. The same catalogue is exposed at
  `/api/v1/rules`, so the UI cannot drift from the engine.”

## 5. Live ingestion — 1.5 minutes

In Terminal A:

```bash
KEY="$(grep '^KESTREL_BOOTSTRAP_API_KEY=' .env | cut -d= -f2-)"
for i in $(seq 1 6); do
  curl -sS -X POST http://localhost:8080/api/v1/ingest \
    -H "Content-Type: application/json" -H "X-API-Key: $KEY" \
    -d '{"event_type":"login_failed","username":"sara",
         "src_ip":"203.0.113.66","host":"kestrel-client"}' | jq -c '{type:.event_type, alerts:[.alerts[].rule_id]}'
done
```

Expected: the fifth request returns `KST-001`; the sixth coalesces into the same alert
(`occurrences` increments). If the queue page is open, the SSE banner reports the new alert.

Then break the key on purpose:

```bash
curl -s -o /dev/null -w '%{http_code}\n' -X POST http://localhost:8080/api/v1/ingest \
  -H "X-API-Key: wrong" -H "Content-Type: application/json" -d '{"event_type":"login_failed"}'
```

Expected: `401`.

Say: “Tenant comes from the key, never from the payload. The key is stored only as a SHA-256 hash.”

## 6. Wazuh path — 2 minutes (if enabled)

1. **Agents** page: client VM, address `192.168.56.10`, active.
2. Terminal: show the agent list and a Wazuh alert document:

```bash
docker compose exec wazuh.manager /var/ossec/bin/agent_control -l
docker compose exec wazuh.manager tail -n 5 /var/ossec/logs/alerts/alerts.json \
  | jq -c '{rule:.rule.description, level:.rule.level, data:.data}'
```

3. Show the custom decoder/rules files (`deploy/wazuh/custom/`).
4. In **Settings → Sync**, run the manual poll. Point out the new **Wazuh** badge in the queue.
5. Explain dedupe: unique `wazuh_doc_id` + PostgreSQL advisory lock, safe with two replicas.

Say: “Wazuh owns detection at the endpoint and the index; Kestrel owns the analyst workflow. The
boundary is read-only, which is also the security boundary.”

## 7. Four ways — 2 minutes

Switch to the architecture slide / README table.

- **VM:** systemd unit, Nginx, native PostgreSQL; one host, lowest complexity.
- **Compose:** same image, named volumes, optional Wazuh tier; repeatable demo.
- **Kubernetes standalone:** app + PostgreSQL + Redis in-cluster; portability proof.
- **Hybrid:** app in minikube, data and Wazuh on the VM; the target architecture.

Show it live if time allows:

```bash
kubectl -n kestrel get pods,hpa,pdb
kubectl -n kestrel scale deployment/kestrel-dashboard --replicas=4
kubectl -n kestrel get pods -l app.kubernetes.io/name=kestrel-dashboard
```

Say: “Two replicas minimum because there is no sticky session; sessions are signed tokens, detection
state is in PostgreSQL, and only one replica polls the indexer thanks to an advisory lock.”

## 8. Measurements and security — 1.5 minutes

- `/healthz` ~2.5 ms, overview ~13 ms, queue ~12 ms on the build host.
- Core stack ~140 MiB RAM; image 213 MB.
- Ingest: 139 events, 0 errors in 10 s with a sequential producer.
- Container hardening: non-root, read-only root, dropped capabilities, NetworkPolicy.
- Tenant isolation, CSRF, rate limits, hashed keys, audit trail.
- Honest caveat: “Measured on the build workstation, not the 6 GB VM; the method is reproducible
  with `make measure`.”

## 9. Close — 30 seconds

> “One codebase, one image, four operational models. Wazuh supplies endpoint signal, Kestrel turns it
> into accountable decisions, and the deployment model is a configuration choice rather than a
> rewrite. The next step would be shared-state rate limiting and a read-only indexer role.”

---

## Q&A preparation

| Likely question | Short answer |
|---|---|
| Why a Wazuh manager if we only listed an indexer? | Agents cannot write to the indexer; the manager is the required ingestion and decoding tier. |
| Why not query the indexer directly in the UI? | Triage state, notes, audit and tenant joins are relational; local materialisation keeps the UI fast and the boundary read-only. |
| What happens if two pods poll at once? | `pg_try_advisory_lock` lets one proceed; the other skips. `wazuh_doc_id` makes retries idempotent. |
| How is tenant isolation enforced? | Server-side `tenant_id` filter on every query; foreign ids return 404. The API key determines the tenant on ingest. |
| Is the demo data real? | No. RFC 5737/3849 ranges and generated lines; declared in the report. |
| Where are the secrets? | Generated locally into `.env`/`secrets.env`, git-ignored, hashed in the DB. The Wazuh lab default is documented and rotatable. |
| What would you fix first for production? | TLS everywhere, Redis-backed rate limits/sessions, MFA, read-only indexer role, migrations. |
| Why FastAPI and not Django? | Small surface, typed request models, automatic OpenAPI, async SSE; Jinja keeps the UI server-rendered and offline. |
| How does the UI stay current? | SSE stream with polling fallback; the stream catches up by `created_at`, so reconnects do not lose alerts. |
| What is the failure mode of the hybrid model? | The VM data tier is shared fate; losing it takes down both stages. That is the trade-off for data locality and a smaller cluster. |

## Recovery moves

| Problem | Recovery |
|---|---|
| Login fails | Re-read `make creds`; clear cookies if the secret changed. |
| No alerts after ingest | Check the response body; the fifth failure is required for KST-001. |
| Wazuh page empty | Wait 45 s or press Sync; check indexer credentials. |
| Pods not ready | `kubectl -n kestrel describe pod`; usually the DB URL or `host.minikube.internal`. |
| Projector resolution low | Browser zoom 110%; the layout is responsive down to 390 px (see `09-mobile.png`). |
