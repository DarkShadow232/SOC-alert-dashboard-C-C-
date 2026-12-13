# Kestrel SOC — Security model

This is a course lab, but it is designed like a small multi-tenant service. This document states
what is protected, against whom, which controls exist, and — importantly — what is deliberately out
of scope.

## 1. Assets

| Asset | Why it matters | Store |
|---|---|---|
| Alert and event data | Reveals monitored hosts, users, source addresses | PostgreSQL |
| Triage decisions and notes | Accountability and incident history | PostgreSQL |
| User credentials | Account takeover | PostgreSQL, PBKDF2 hashes |
| Session tokens | Impersonation | Signed JWT in HttpOnly cookie |
| Ingestion API keys | Attacker could inject false or noisy data | SHA-256 hashes in PostgreSQL |
| Wazuh indexer credentials | Read all raw alerts | `.env`, container env |
| TLS private keys | Decrypt/impersonate Wazuh components | `deploy/wazuh/config/certs` (git-ignored) |
| `.env` | All of the above | Host filesystem, mode 600 |

## 2. Actors and trust boundaries

```mermaid
flowchart TB
  internet(("Untrusted network"))
  analyst["Analyst browser"]
  producer["Event producer /<br/>client forwarder"]
  subgraph edge["Edge (server VM)"]
    ng["Nginx<br/>rate limit, ACL"]
  end
  subgraph app["Application trust zone"]
    dash["Kestrel dashboard"]
    pg[("PostgreSQL")]
    redis[("Redis")]
  end
  subgraph wazuh["Wazuh trust zone"]
    mgr["Manager"]
    idx[("Indexer")]
  end
  analyst -->|"HTTP(S), cookie"| ng
  producer -->|"HTTP(S), API key"| ng
  ng --> dash
  dash --> pg
  dash --> redis
  dash -->|"read-only TLS"| idx
  mgr --> idx
  agent["Wazuh agent"] -->|"encrypted 1514"| mgr
  internet -.->|"must not reach 5432/6379/9200"| pg
```

Trust assumptions:

- The host and Docker daemon are trusted (root on the VM is game over).
- The host-only network `192.168.56.0/24` is lab-internal, not internet-exposed.
- Wazuh components are trusted infrastructure; Kestrel treats indexer content as untrusted data
  (it is rendered escaped).
- The browser is not trusted to enforce authorisation; every request re-checks the role and tenant.

## 3. Threat model (STRIDE, abbreviated)

| Threat | Example | Control |
|---|---|---|
| **Spoofing** | Stolen cookie or API key | HttpOnly/SameSite cookies, short TTL, key hashing, revocation, audit |
| **Tampering** | Change an alert status without permission | Server-side role check, CSRF token, tenant filter, audit log |
| **Repudiation** | “I never closed that alert” | Append-only notes and audit entries with actor, IP, timestamp |
| **Information disclosure** | Read another tenant's alert by guessing an id | Every query filters `tenant_id`; foreign ids return 404 |
| **Denial of service** | Flood ingestion or login | Nginx rate limits, per-key limiter, body size cap, connection limit |
| **Elevation of privilege** | Viewer calls the triage endpoint directly | `require_role("analyst")`, CSRF, no client-side-only checks |
| **Injection** | SQL or XSS through log fields | SQLAlchemy bound parameters; Jinja autoescaping; strict CSP |
| **Supply chain** | Malicious dependency | Pinned versions, slim base image, CI build, no CDN |

## 4. Authentication

### 4.1 Human accounts

- Passwords are stored as `pbkdf2_sha256$<iterations>$<salt>$<hash>` with 260,000 iterations
  (`app/auth.py`). Verification uses `hmac.compare_digest`.
- Minimum length is enforced by the seeded/generated passwords; the login form does not reveal
  whether the email exists.
- On success a JWT is minted with `sub` (user id), `tid` (tenant id), `role`, `csrf`, `iat`, `exp`.
- The token lives in the `kestrel_session` cookie: `HttpOnly`, `SameSite=Lax`, `Secure` when the
  public origin is HTTPS, path `/`.

### 4.2 Machine accounts

- API keys look like `kst_live_<43 url-safe chars>`.
- Only a SHA-256 digest and a 16-character prefix are stored; the full key is shown once at creation.
- A key belongs to exactly one tenant. Ingestion derives the tenant from the key, never from the
  payload.
- Revocation sets `revoked_at`; the authentication query ignores revoked keys immediately.
- `last_used_at` is updated on use for inventory and stale-key cleanup.

### 4.3 Bearer tokens

`POST /api/v1/auth/token` returns the same JWT for scripts. The API accepts either the cookie or
`Authorization: Bearer`. CSRF is required only for cookie-authenticated writes; bearer calls are
immune to CSRF by construction.

## 5. Authorisation and tenant isolation

- Roles: `viewer` < `analyst` < `admin`. `require_role` is a FastAPI dependency; routes cannot opt
  out accidentally.
- Tenant isolation is enforced in `services.py` and every inline query: `Alert.tenant_id ==
  user.tenant_id`, `Event.tenant_id`, `ApiKey.tenant_id`, `AuditLog.tenant_id`.
- Object-level checks return **404**, not 403, for foreign ids, so ids cannot be enumerated.
- Assignees must belong to the same tenant; API key creation is admin-only.
- The UI hides controls by role, but the server is the enforcement point.

## 6. Request forgery, injection and browser controls

| Control | Implementation |
|---|---|
| CSRF | Per-session random claim; hidden `csrf_token` on every form; `X-CSRF-Token` for JSON writes; compared with `compare_digest`. |
| Origin check | Unsafe methods with an `Origin` header must match the configured origin or the request host. |
| XSS | Jinja autoescape on; no `|safe` on user/Wazuh data; no `innerHTML` with server strings; SSE payloads inserted with `textContent`. |
| CSP | `default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'`. |
| Clickjacking | `X-Frame-Options: DENY` + `frame-ancestors 'none'`. |
| MIME sniffing | `X-Content-Type-Options: nosniff`. |
| Referrer leakage | `Referrer-Policy: same-origin`. |
| SQL injection | SQLAlchemy Core/ORM bound parameters; no string-built SQL except advisory-lock constants. |
| Open redirect | `_safe_next` only allows local paths. |
| Session fixation | A fresh token is minted on login; the cookie is replaced. |
| Logout | Cookie cleared and the event audited. |

## 7. Rate limiting and resource limits

| Layer | Limit | Notes |
|---|---|---|
| Nginx ingestion | 10 r/s, burst 40, 20 concurrent connections per address | Coarse cluster-wide guard |
| Nginx login | 20 r/min, burst 10 | Slows credential stuffing |
| Application login | 12 attempts / 5 min per address | In-memory, per replica |
| Application ingestion | 600 events/min per key + address | In-memory, per replica |
| Request body | 2 MB at Nginx; Pydantic field limits | Prevents large-payload abuse |
| Query page size | 1–100 | Bounded database work |
| Containers | CPU/memory requests and limits; read-only root; 64 MiB `/tmp` tmpfs | Noisy-neighbour and fork-bomb resistance |

The application limiter is intentionally simple. In a real deployment it would move to Redis so the
limit is shared across replicas; `cache.py` already provides the connection.

## 8. Secrets management

- `make bootstrap` generates every secret with `openssl rand`; nothing is hard-coded in the image.
- `.env`, `deploy/kubernetes/**/secrets.env`, `*.pem`, `*.key` and `backups/` are git-ignored.
- Compose injects secrets through `env_file`/`environment`; Kubernetes uses an opaque Secret
  generated by Kustomize from `secrets.env` (never committed).
- The VM installer writes `/etc/kestrel/kestrel.env` as `root:kestrel 0640` and the systemd unit
  runs as the unprivileged `kestrel` user.
- The Wazuh demo password (`SecretPassword`) is a documented lab default. `make rotate-wazuh`
  prints the bcrypt + `securityadmin.sh` procedure. **Rotate it before any public recording.**
- Backups are mode 600; the destination directory is mode 700.

Operational rules:

1. Never paste `.env` into chat, slides, Git or the report.
2. Run `make creds` in a terminal that is not being recorded.
3. Rotate the bootstrap API key after the demonstration (Settings → Revoke, then create a new one).
4. If a key leaks, revoke it first, then investigate `last_used_at` and the audit trail.

## 9. Container and Kubernetes hardening

| Control | Compose | Kubernetes |
|---|---|---|
| Non-root | `USER 10001` | `runAsNonRoot`, `runAsUser: 10001` |
| Read-only root | `read_only: true` + tmpfs | `readOnlyRootFilesystem: true` + emptyDir |
| Capabilities | `cap_drop: ALL` | `drop: ["ALL"]` |
| Privilege escalation | `no-new-privileges` | `allowPrivilegeEscalation: false` |
| Seccomp | default | `RuntimeDefault` |
| Resource limits | Compose limits on Wazuh; add for app in production | requests/limits on every container |
| Network | dedicated bridge | NetworkPolicy: ingress only from ingress-nginx/monitoring/node CIDRs; egress DNS + data ports |
| Service account | n/a | dedicated SA, token not mounted |
| Availability | restart policy | 2 replicas, PDB, rolling update `maxUnavailable: 0` |
| Namespace | n/a | `pod-security.kubernetes.io/enforce: restricted` |

## 10. Wazuh channel

- Agent → manager: Wazuh's encrypted agent protocol on 1514/tcp; enrollment on 1515/tcp.
- Manager → indexer: Filebeat over TLS with a client certificate and CA verification.
- Dashboard → indexer: HTTPS with a read-only polling account (`admin` in the lab; a dedicated
  read-only role in production). `KESTREL_INDEXER_VERIFY_TLS=false` is a **lab-only** setting for the
  self-signed certificate.
- Kestrel never writes to Wazuh indices and never executes active responses.
- Wazuh alert text is treated as untrusted: escaped in HTML and truncated before storage.

## 11. Auditing and monitoring

`AuditLog` records login success/failure, logout, triage changes, notes, key creation/revocation,
member creation and manual Wazuh syncs. Each row has tenant, actor, action, target, short detail, IP
and timestamp. The dashboard shows the latest 100 entries per tenant.

Prometheus metrics (`/metrics`) expose request counts/latency by route, ingestion outcomes, alerts
created by severity/rule, and indexer up/down. Nginx restricts `/metrics` to private ranges.

## 12. Residual risks and production checklist

Accepted lab limitations:

1. **HTTP, not HTTPS.** TLS terminates at Nginx in production; the lab uses HTTP on the host-only
   network. Set `KESTREL_PUBLIC_ORIGIN=https://…` to enable Secure cookies and HSTS.
2. **In-memory rate limits** are per replica and reset on restart.
3. **No MFA, password reset or email verification.**
4. **No token revocation list.** A stolen JWT is valid until expiry (8 h default); rotate the secret
   to invalidate all sessions.
5. **Demo Wazuh password** until `make rotate-wazuh` is run.
6. **No Wazuh cluster / indexer HA.** Single node is a single point of failure.
7. **Schema creation at boot**, not versioned migrations. Acceptable for an additive course schema;
   production should use Alembic.
8. **Synthetic data only.** Never point the agent at a real workstation or production logs.

Before exposing beyond the lab:

- [ ] TLS everywhere, HSTS, Secure cookies, real hostnames.
- [ ] Dedicated read-only indexer role and least-privilege database role.
- [ ] Move rate limits and sessions to Redis; add refresh/revocation.
- [ ] MFA for admins; password policy and reset flow.
- [ ] External secret manager or sealed secrets; rotate all lab values.
- [ ] Centralised logs, alerting on audit anomalies, backup restore drills.
- [ ] Dependency and image scanning in CI; pin digests.
- [ ] Penetration test and a review of tenant-isolation queries.
