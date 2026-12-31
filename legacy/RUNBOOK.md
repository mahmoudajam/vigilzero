# vigilzero — IS Operations Incident Response Runbook

> **Environment:** Ubuntu VM · k3s / minikube · namespace `vigilzero`
> **API NodePort:** `http://<VM_IP>:30090`
> **Last updated:** 2026-11-17

---

## Table of Contents

1. [Incident 1 — CrashLoopBackOff (corrupted Secret)](#incident-1--crashloopbackoff-corrupted-secret)
2. [Incident 2 — OOMKilled (tight memory limit)](#incident-2--oomkilled-tight-memory-limit)
3. [Incident 3 — CoreDNS / Service Selector Mismatch](#incident-3--coredns--service-selector-mismatch)
4. [Incident 4 — DB Connection Exhaustion / 503 Health](#incident-4--db-connection-exhaustion--503-health)

---

## Incident 1 — CrashLoopBackOff (corrupted Secret)

### Trigger command
```bash
./scripts/simulate_incident.sh --break-secret
```

### Alert symptoms
- `kubectl get pods -n vigilzero` shows `vigilzero-api-*` pods in **CrashLoopBackOff**
- Restart count climbing (column 4)
- `/health` returns **connection refused** or times out

### Step-by-step triage

```bash
# 1. confirm crash loop
kubectl get pods -n vigilzero

# 2. inspect the failing pod events
kubectl describe pod -n vigilzero -l app=vigilzero-api | tail -40

# 3. read the most recent crash logs
kubectl logs -n vigilzero -l app=vigilzero-api --previous --tail=80

# 4. verify the secret value is corrupted
kubectl get secret vigilzero-secret -n vigilzero -o jsonpath='{.data.DATABASE_URL}' | base64 -d
# Expected: postgresql://vigilzero:vigilzero_pass@vigilzero-postgres:5432/vigilzero
# Actual (broken): invalid://base64

# 5. confirm the env var reached the container
kubectl exec -n vigilzero deploy/vigilzero-api -- sh -c 'echo $DATABASE_URL'
```

### Resolution
```bash
# patch the secret with the correct base64-encoded value
CORRECT_URL=$(echo -n 'postgresql://vigilzero:vigilzero_pass@vigilzero-postgres:5432/vigilzero' | base64 -w0)
kubectl patch secret vigilzero-secret -n vigilzero --type='json' \
  -p="[{\"op\":\"replace\",\"path\":\"/data/DATABASE_URL\",\"value\":\"${CORRECT_URL}\"}]"

# trigger a rolling restart to pick up the corrected secret
kubectl rollout restart deployment/vigilzero-api -n vigilzero

# watch pods recover
kubectl get pods -n vigilzero -w

# verify health
curl http://<VM_IP>:30090/health
```

### Root Cause Analysis (RCA)
| Field | Detail |
|---|---|
| **What broke** | The `DATABASE_URL` key in `vigilzero-secret` was overwritten with a corrupted base64 value (`invalid://base64`). |
| **Why vigilzero-api crashed** | FastAPI's lifespan startup handler calls `asyncpg.create_pool()`. An invalid connection URI raises immediately, causing the process to exit with code 1; Kubernetes then enters CrashLoopBackOff with exponential back-off. |
| **Detection gap** | No Secret mutation audit policy (OPA/Gatekeeper or Kyverno) was enforcing schema on the SECRET value. |
| **Corrective action** | Restored the correct URI; added a Kyverno policy to validate Secret key names in future. |
| **Prevention** | Use external secrets management (Vault, AWS Secrets Manager) with read-only Kubernetes Secret projections. |

---

## Incident 2 — OOMKilled (tight memory limit)

### Trigger command
```bash
./scripts/simulate_incident.sh --break-oom
```

### Alert symptoms
- `kubectl get pods -n vigilzero` shows `vigilzero-worker-*` with status **OOMKilled** or **Error**
- Restart count rising rapidly
- No probe data written to PostgreSQL during the outage window
- `kubectl describe pod` shows `Reason: OOMKilled` under `Last State`

### Step-by-step triage

```bash
# 1. check pod status
kubectl get pods -n vigilzero

# 2. inspect last state
kubectl describe pod -n vigilzero -l app=vigilzero-worker | grep -A 10 "Last State"

# 3. check resource limits currently applied
kubectl get deployment vigilzero-worker -n vigilzero -o jsonpath='{.spec.template.spec.containers[0].resources}'

# 4. check node-level memory pressure
kubectl describe nodes | grep -A 10 "Conditions:"

# 5. view the worker's last log lines before OOM
kubectl logs -n vigilzero -l app=vigilzero-worker --previous --tail=50
```

### Resolution
```bash
# restore memory limit to production value
kubectl patch deployment vigilzero-worker -n vigilzero --type='json' \
  -p='[{"op":"replace","path":"/spec/template/spec/containers/0/resources/limits/memory","value":"128Mi"}]'

# watch the worker pod stabilise
kubectl rollout status deployment/vigilzero-worker -n vigilzero

# confirm no more OOMKills
kubectl describe pod -n vigilzero -l app=vigilzero-worker | grep -A 5 "Last State"
```

### Root Cause Analysis (RCA)
| Field | Detail |
|---|---|
| **What broke** | Memory limit on `vigilzero-worker` was reduced to `20Mi`. The asyncpg connection pool and httpx client alone exceed this allocation. |
| **Why it OOMKilled** | The Linux OOM killer terminates the process when container memory exceeds the cgroup limit. Kubernetes reflects this as `OOMKilled`. |
| **Detection gap** | No VPA (Vertical Pod Autoscaler) recommendation was reviewed before the limit change. |
| **Corrective action** | Restored limit to `128Mi` (empirically sufficient; asyncpg + httpx steady state ≈ 45–65 MiB). |
| **Prevention** | Add Prometheus alert `container_oom_events_total > 0`; enforce PodDisruptionBudget and resource review in change management process. |

---

## Incident 3 — CoreDNS / Service Selector Mismatch

### Trigger command
```bash
./scripts/simulate_incident.sh --break-dns
```

### Alert symptoms
- `vigilzero-worker` logs show repeated connection errors to `vigilzero-postgres`
- `kubectl get endpoints vigilzero-postgres -n vigilzero` shows **no endpoints** (`<none>`)
- `/health` on the API may remain green (API has its own pool) while the worker silently drops probes
- Probe gap visible in `/sla/summary` — `last_probed_at` stops advancing

### Step-by-step triage

```bash
# 1. check endpoints — empty = selector mismatch
kubectl get endpoints -n vigilzero

# 2. compare Service selector vs Pod labels
kubectl get service vigilzero-postgres -n vigilzero -o jsonpath='{.spec.selector}'
kubectl get pods -n vigilzero -l app=vigilzero-postgres --show-labels

# 3. exec into worker and try DNS
kubectl exec -it -n vigilzero deploy/vigilzero-worker -- sh
  nslookup vigilzero-postgres
  # Resolves? Then DNS ok; check port
  nc -zv vigilzero-postgres 5432
  exit

# 4. confirm the postgres pod itself is healthy
kubectl get pods -n vigilzero -l app=vigilzero-postgres

# 5. check Service YAML for the broken selector
kubectl describe service vigilzero-postgres -n vigilzero
```

### Resolution
```bash
# fix the selector back to the correct label value
kubectl patch service vigilzero-postgres -n vigilzero --type='json' \
  -p='[{"op":"replace","path":"/spec/selector/app","value":"vigilzero-postgres"}]'

# endpoints should repopulate within a few seconds
kubectl get endpoints -n vigilzero -w

# verify worker reconnects
kubectl logs -n vigilzero -l app=vigilzero-worker --tail=30 -f
```

### Root Cause Analysis (RCA)
| Field | Detail |
|---|---|
| **What broke** | The `spec.selector` on the `vigilzero-postgres` Service was changed from `app: vigilzero-postgres` to `app: vigilzero-postgres-BROKEN`. |
| **Why traffic stopped** | Kubernetes EndpointSlice controller found zero matching Pods; CoreDNS resolved the service name correctly to the ClusterIP, but the iptables DNAT rules had no backend — connections timed out. |
| **Detection gap** | No automated label-consistency check in the CI pipeline; selector drift was not caught before `kubectl apply`. |
| **Corrective action** | Corrected the selector; endpoints repopulated within 2 s. |
| **Prevention** | Add `kubectl diff` as a pre-apply step in CI; enforce label conventions with Kyverno or OPA admission webhooks. |

---

## Incident 4 — DB Connection Exhaustion / 503 Health

### Trigger command
```bash
./scripts/simulate_incident.sh --break-db
```

### Alert symptoms
- `curl http://<VM_IP>:30090/health` returns **HTTP 503** with body `{"status":"degraded",...}`
- `vigilzero-api` logs contain `too many connections` or `connection pool exhausted`
- `GET /metrics` also returns 503 (metrics depend on DB connectivity)
- Worker probe cycle fails; incident logs stop accumulating

### Step-by-step triage

```bash
# 1. confirm /health is returning 503
curl -i http://<VM_IP>:30090/health

# 2. read api logs for connection errors
kubectl logs -n vigilzero -l app=vigilzero-api --tail=80 | grep -i "connect\|pool\|error"

# 3. query active connections inside postgres
kubectl exec -it -n vigilzero deploy/vigilzero-postgres -- \
  psql -U vigilzero -c "SELECT count(*), state FROM pg_stat_activity GROUP BY state;"

# 4. check current max_connections setting
kubectl exec -it -n vigilzero deploy/vigilzero-postgres -- \
  psql -U vigilzero -c "SHOW max_connections;"

# 5. inspect the postgres deployment for the injected arg
kubectl get deployment vigilzero-postgres -n vigilzero -o jsonpath='{.spec.template.spec.containers[0].args}'

# 6. check ss output inside the postgres pod
kubectl exec -it -n vigilzero deploy/vigilzero-postgres -- sh -c "ss -tna | grep 5432"
```

### Resolution
```bash
# remove the injected -c max_connections=2 arg to restore default (100)
kubectl patch deployment vigilzero-postgres -n vigilzero --type='json' \
  -p='[{"op":"remove","path":"/spec/template/spec/containers/0/args"}]'

# wait for postgres to restart cleanly
kubectl rollout status deployment/vigilzero-postgres -n vigilzero

# confirm /health recovers
watch -n3 'curl -s http://<VM_IP>:30090/health'

# confirm probe data resumes
curl -s http://<VM_IP>:30090/sla/summary | python3 -m json.tool
```

### Root Cause Analysis (RCA)
| Field | Detail |
|---|---|
| **What broke** | PostgreSQL `max_connections` was reduced to `2` via a container command-line override. With a 2-pod API deployment (2 pools of min_size=2 each) plus the worker pool, demand immediately exceeded capacity. |
| **Why /health returned 503** | `asyncpg.create_pool()` and `pool.acquire()` raise `TooManyConnectionsError` when the server rejects new connections; the `/health` handler catches any exception and returns HTTP 503. |
| **Detection gap** | No PgBouncer connection pooler in front of PostgreSQL; no alert on `pg_stat_activity` connection count relative to `max_connections`. |
| **Corrective action** | Removed the resource-limiting arg; PostgreSQL restarted with the default `max_connections=100`. |
| **Prevention** | Deploy PgBouncer as a sidecar or separate Deployment; alert when `active_connections / max_connections > 0.8`; validate Deployment args in CI before apply. |

---

*vigilzero runbook — maintained by the IS Operations team.*
