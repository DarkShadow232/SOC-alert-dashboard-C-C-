# Kubernetes manifests (Kustomize)

Two overlays share one base. The image is identical to the Compose and VM deployments; only
configuration and the data tier change.

```
deploy/kubernetes/
├── base/                         namespace, ServiceAccount, ConfigMap, Deployment,
│                                 Service, Ingress, HPA, PDB, NetworkPolicy
├── overlays/hybrid/              app in minikube, PostgreSQL/Redis/Wazuh on the VM
├── overlays/standalone/          PostgreSQL + Redis in-cluster, no Wazuh
├── secrets.env.example           template for the generated Secret
└── README.md
```

## What the base guarantees

| Object | Setting |
|---|---|
| Deployment | 2 replicas, `maxUnavailable: 0`, rolling update, startup/readiness/liveness probes |
| Pod | non-root UID 10001, read-only root FS, dropped capabilities, `RuntimeDefault` seccomp, dedicated ServiceAccount with no token |
| Resources | requests 100m CPU / 192 MiB; limits 500m / 512 MiB |
| Service | ClusterIP 80 → 8000 |
| NodePort | 30080 (used by the demo URL) |
| Ingress | `kestrel.local` → Service |
| HPA | min 2, max 4, 70% CPU (requires `metrics-server`) |
| PDB | `minAvailable: 1` |
| NetworkPolicy | ingress from ingress-nginx, monitoring and the node CIDR; egress DNS + 5432/6379/9200 |
| Namespace | Pod Security Admission `restricted` |

## Secrets

Never commit a Secret. `scripts/create-secrets.sh` converts the git-ignored `.env` into a
git-ignored `secrets.env`, and Kustomize generates the opaque Secret from it:

```bash
./scripts/create-secrets.sh hybrid       # writes overlays/hybrid/secrets.env (mode 600)
./scripts/create-secrets.sh standalone
```

`secrets.env` is read literally by Kustomize: no quotes, no `export`, one `KEY=value` per line.
`secrets.env.example` documents every required key.

## Hybrid overlay (recommended for the demo)

The pods reach the VM data tier through `host.minikube.internal`:

- PostgreSQL `host.minikube.internal:5432`
- Redis `host.minikube.internal:6379`
- Wazuh indexer `https://host.minikube.internal:9200`

Start the VM tier first:

```bash
make up            # PostgreSQL + Redis (+ dashboard/nginx, harmless)
make up-wazuh      # optional, if the Wazuh path is demonstrated
make k8s-up
```

`make k8s-up` = `create-secrets.sh hybrid` + build + `minikube image load` + `kubectl apply -k`.
It restarts the Deployment so a changed ConfigMap/Secret takes effect, then waits for the rollout.

The dashboard retries the database connection for up to 60 s at startup, so it survives a slow
`postgres` container without crash-looping.

Access:

```bash
kubectl -n kestrel get pods,svc,hpa,pdb -o wide
minikube ip                                  # e.g. 192.168.49.2
open http://$(minikube ip):30080
# Ingress: echo "$(minikube ip) kestrel.local" | sudo tee -a /etc/hosts
#          open http://kestrel.local
```

On Linux with the Docker driver, `minikube ip` is routable from the host. If it is not in your
environment, use `kubectl -n kestrel port-forward svc/kestrel-dashboard 8080:80`.

## Standalone overlay

Everything runs in the cluster; Wazuh polling is disabled (`KESTREL_INDEXER_URL` is empty):

```bash
make k8s-standalone
kubectl -n kestrel get pods,pvc
```

Includes a PostgreSQL StatefulSet (2 GiB PVC, `pg_trgm`, UTC) and a Redis Deployment with an
`emptyDir`. Both run under the restricted Pod Security profile.

## Switching overlays

`kubectl apply -k` does not delete resources that the previous overlay created. Switch cleanly:

```bash
make k8s-down            # deletes the namespace and everything in it
make k8s-up              # or make k8s-standalone
```

## Scaling and self-healing demo

```bash
kubectl -n kestrel get hpa
kubectl -n kestrel scale deployment/kestrel-dashboard --replicas=4
kubectl -n kestrel get pods -l app.kubernetes.io/name=kestrel-dashboard
kubectl -n kestrel delete pod -l app.kubernetes.io/name=kestrel-dashboard --wait=false
kubectl -n kestrel get pods -w
```

The HPA needs 60–90 seconds after `metrics-server` starts before it reports `cpu: x%/70%`. Until
then it shows `<unknown>` and logs `FailedGetResourceMetric`; this is a warm-up, not a failure
(`kubectl top pods` may already work).

A load generator for the HPA:

```bash
kubectl -n kestrel run load --rm -it --image=busybox:1.36 --restart=Never -- \
  sh -c 'while true; do wget -q -O- http://kestrel-dashboard/healthz; done'
```

## Validation without a cluster

```bash
kubectl kustomize deploy/kubernetes/overlays/hybrid >/dev/null
kubectl kustomize deploy/kubernetes/overlays/standalone >/dev/null
docker compose config --quiet
```

CI renders both overlays and validates the Compose file on every push.

## Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| `ImagePullBackOff` / `ErrImageNeverPull` | image only in the host daemon | `make k8s-build` (`minikube image load`) |
| Pod stuck `ContainerCreating`, PVC pending | storage provisioner not ready | `kubectl -n kestrel get pvc`; wait or `minikube addons enable storage-provisioner` |
| `failed to resolve host 'kestrel-postgres'` | DB Service not ready at startup | fixed by the 60 s connection retry; check the postgres pod |
| `host.minikube.internal` refused | VM service not published or firewall | `nc -z 192.168.56.20 5432`; check Compose port mapping |
| HPA `cpu: <unknown>` | metrics-server warm-up | wait 60–90 s; `kubectl top pods` |
| Ingress 404 | addon or `/etc/hosts` missing | `minikube addons enable ingress`; add `kestrel.local` |
| PSA `runAsNonRoot` violation | third-party image runs as root | add a `securityContext` or relax the namespace label for that workload only |
| Pod restarts after ConfigMap change | env vars are read at start | `make k8s-up` already restarts the Deployment |
