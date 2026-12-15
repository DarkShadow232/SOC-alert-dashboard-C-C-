# Wazuh tier (optional)

Kestrel works without Wazuh — the ingestion API and YAML detection engine are enough for the
dashboard demo. This directory adds the **official Wazuh 4.14.4 data plane** so the project also
shows a real agent → manager → indexer path.

```
deploy/wazuh/
├── certs.yml                  node names and SANs for the certificate generator
├── generate-certs.yml         one-shot official wazuh-certs-generator container
├── config/
│   ├── certs/                 generated TLS material (git-ignored, .gitkeep only)
│   ├── filebeat/filebeat.yml  manager -> indexer shipping (TLS)
│   ├── wazuh_indexer/         indexer config + demo internal users
│   ├── wazuh_cluster/         manager policy (custom rules, vuln feeds off)
│   └── wazuh_dashboard/       optional native Wazuh UI on https://<host>:5601
└── custom/
    ├── decoders/kestrel-demo.xml   parses the synthetic demo line
    └── rules/kestrel-demo.xml      local rules 100100–100140
```

## Profiles

The Wazuh containers are behind Compose profiles so the core stack stays small:

| Command | Adds |
|---|---|
| `make up` | nginx, dashboard, PostgreSQL, Redis |
| `make up-wazuh` | + `wazuh.indexer`, `wazuh.manager` |
| `make up-wazuh-ui` | + native Wazuh dashboard on <https://localhost:5601> |
| `make down-wazuh` | stops every profile |

## Certificates

`make up-wazuh` depends on `make certs`, which runs the official generator once:

```bash
make certs
ls deploy/wazuh/config/certs
# root-ca.pem  root-ca-key.pem  admin.pem  admin-key.pem
# wazuh.indexer.pem/-key.pem  wazuh.manager.pem/-key.pem  filebeat.pem/-key.pem
```

The directory is git-ignored. Regenerate with:

```bash
docker compose -f deploy/wazuh/generate-certs.yml run --rm generator
chmod 600 deploy/wazuh/config/certs/*-key.pem
```

The indexer certificate SANs are defined in `certs.yml` (`wazuh.indexer`, `localhost`,
`127.0.0.1`, `192.168.56.20`). Change `KESTREL_INDEXER_URL` and the SAN list together if you use a
different address.

## Ports

| Port | Purpose |
|---|---|
| 1514/tcp | Agent data channel (encrypted agent protocol) |
| 1515/tcp | Agent enrollment |
| 55000/tcp | Wazuh manager API (optional, used by `indexer.py` fallbacks) |
| 9200/tcp | Indexer REST API, TLS |
| 5601/tcp | Optional native Wazuh dashboard |
| 514/udp | Syslog (optional) |

## Credentials

The lab ships `internal_users.yml` with the published Wazuh demo hash for `admin` +
`SecretPassword`. It is intentionally a **lab default**, not a secret. Rotate it before any public
recording:

```bash
make rotate-wazuh          # prints the bcrypt hash and securityadmin commands
source .env
curl -sk -u "admin:${WAZUH_INDEXER_PASSWORD}" https://localhost:9200/_cluster/health | jq
```

`scripts/bootstrap.sh` keeps `WAZUH_INDEXER_PASSWORD=SecretPassword` and warns about it. If you
change the value in `.env`, update `internal_users.yml` and re-run the indexer security admin (see
the script output) — the password in `.env` and the hash in the YAML must match.

The optional native Wazuh UI (`make up-wazuh-ui`) is served over HTTPS on port 5601 with the same
self-signed certificate: browse to <https://localhost:5601> and log in as `admin` /
`SecretPassword`. The UI entrypoint writes the manager API URL and password from the container
environment into `wazuh.yml`, so it always matches the generated `WAZUH_API_PASSWORD`.

The manager API password (`WAZUH_API_PASSWORD`) must contain upper and lower case, a digit and a
symbol, or Wazuh's `create_user.py` rejects it with `Insecure user password provided` and `wazuh-apid`
fails to start. `bootstrap.sh` generates a compliant value (`Wazuh!` + random alphanumerics).

## Custom content

The client VM writes lines in this shape:

```
kestrel-demo tenant=northwind-demo event=login_failed user=maya srcip=203.0.113.66 host=kestrel-client
```

`custom/decoders/kestrel-demo.xml` extracts `data.tenant`, `data.event`, `data.dstuser`,
`data.srcip` and `data.host` (Wazuh maps the `user` capture to `dstuser`), and the rules raise:

| Rule | Behaviour |
|---|---|
| 100100 | base match for every decoded `kestrel-demo` line |
| 100110 | failed login (level 5) |
| 100111 | brute force: 5 failures from one source in 60 s (level 10) |
| 100120 | successful login baseline (level 3) |
| 100121 | quiet-hours successful login (level 7) |
| 100125 | privileged account login (level 10) |
| 100130 | HTTP request baseline (level 0) |
| 100131 | request spike: 40 requests from one source in 60 s (level 7) |
| 100140 | sudo activity (level 8) |

Kestrel reads the tenant from `data.tenant` (falling back to `data.kestrel.tenant` and `tenant`) and
polls `wazuh-alerts-*` read-only. Imported documents are deduplicated by `_id`.

## Verification

```bash
make up-wazuh
docker compose --profile wazuh ps
source .env
curl -sk -u "admin:${WAZUH_INDEXER_PASSWORD}" https://localhost:9200/_cluster/health | jq .status
docker compose exec wazuh.manager /var/ossec/bin/wazuh-control info
docker compose exec wazuh.manager /var/ossec/bin/agent_control -l
docker compose exec wazuh.manager tail -n 5 /var/ossec/logs/alerts/alerts.json \
  | jq -c '{rule:.rule.description, level:.rule.level, data:.data}'
```

In the dashboard, **Settings → Sync** triggers an immediate indexer poll (admin only). Otherwise the
background task polls every `KESTREL_INDEXER_POLL_SECONDS` (45 s by default).

## Resource notes

- The indexer JVM is capped at 512 MB (`INDEXER_JAVA_OPTS`), which is enough for a demo but takes
  ~1.0 GiB RSS in practice; the manager takes ~0.4–0.5 GiB and the optional native UI ~180 MiB.
- Vulnerability feeds are disabled in `config/wazuh_cluster/wazuh_manager.conf` to save ~1 GB.
- The manager runs single-node with the cluster disabled; this is a lab, not HA.
- First indexer boot takes 60–120 s. `docker compose ps` will show `starting` until then.

## Troubleshooting

| Symptom | Fix |
|---|---|
| `indexer` restarts with `vm.max_map_count` | `sudo sysctl -w vm.max_map_count=262144` on the VM |
| Filebeat certificate errors | re-run `make certs`, then recreate the manager container |
| `401` from `/_cluster/health` | `.env` password and `internal_users.yml` hash diverged |
| `certificate verify failed` in Kestrel logs | lab self-signed cert: set `KESTREL_INDEXER_VERIFY_TLS=false` |
| Agent never enrolls | check 1514/1515 reachability and the manager address in `ossec.conf` |
| Alerts not imported | wait for the poll, or press **Sync**; check `data.tenant` in a raw document |
| Native UI loads but shows no manager API | check `docker logs kestrel-wazuh-ui`; the template is copied into the config volume at start-up, so recreate the container after editing `wazuh.yml` |
