# vigilzero (Legacy Docker / PostgreSQL / Kubernetes Archive)

> **Status: Archived Reference Only**  
> The active codebase is the standalone Windows CLI and dashboard (`vigilzero/`, `build.ps1`, `run_vigilzero.py`) in the repository root.  
> Everything in `legacy/` is preserved as reference material for the earlier multi-container FastAPI + PostgreSQL + Kubernetes (`k3s` / `minikube`) implementation.

## Contents

- `api/` — FastAPI backend and multi-tab web UI (`legacy/api/ui/index.html`) including SLA views, QA sandbox, webhook settings, Prometheus `/metrics`, and the multi-provider AI DevSecOps copilot.
- `worker/` — Asyncio background probe daemon (`prober.py`) writing to PostgreSQL.
- `k8s/` — Kubernetes manifests (`namespace.yaml`, `configmap.yaml`, `secret.yaml`, `postgres.yaml`, `api-deployment.yaml`, `api-service.yaml`, `worker-deployment.yaml`).
- `scripts/` — Shell helpers (`ops_check.sh`, `simulate_incident.sh`).
- `tests/test_package.py` — Smoke tests for `legacy/api` and `legacy/worker`.
- `docker-compose.yml`, `Dockerfile.api`, `Dockerfile.worker`, `.env.example` — Container build and Compose orchestration files.
- `RUNBOOK.md` — Kubernetes incident response runbook.

## Running the Legacy Stack (from `legacy/`)

```powershell
cd legacy
cp .env.example .env
docker compose up -d --build
```

Then open http://127.0.0.1:8000 (or see [RUNBOOK.md](RUNBOOK.md) for Kubernetes NodePort `:30090` triage).
