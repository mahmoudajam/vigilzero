#!/usr/bin/env bash
# vigilzero simulate_incident.sh — chaos injection for live triage practice
#
# Flags:
#   --break-secret   Corrupt the vigilzero-secret → CrashLoopBackOff on api
#   --break-oom      Tighten worker memory limit  → OOMKilled
#   --break-dns      Break Service selector       → DNS/connectivity failure
#   --break-db       Exhaust DB connections       → /health returns 503
#
# Usage: ./scripts/simulate_incident.sh --break-secret
#        ./scripts/simulate_incident.sh --break-oom
#
# RESTORE after each incident with the matching rollback command shown.
set -euo pipefail

NS="vigilzero"

usage() {
  echo "Usage: $0 [--break-secret | --break-oom | --break-dns | --break-db]"
  exit 1
}

[ $# -eq 0 ] && usage

case "$1" in

# ── Incident 1: Corrupt Secret → CrashLoopBackOff ───────────────────────────
--break-secret)
  echo "[vigilzero simulate] Injecting broken DATABASE_URL into vigilzero-secret..."
  kubectl patch secret vigilzero-secret -n "$NS" \
    --type='json' \
    -p='[{"op":"replace","path":"/data/DATABASE_URL","value":"aW52YWxpZDovL2Jhc2U2NA=="}]'
  echo "[vigilzero simulate] Triggering rolling restart of vigilzero-api..."
  kubectl rollout restart deployment/vigilzero-api -n "$NS"
  echo "[vigilzero simulate] ✅ Incident 1 injected."
  echo ""
  echo "  Observe with:   kubectl get pods -n ${NS} -w"
  echo "  Logs:           kubectl logs -n ${NS} -l app=vigilzero-api --tail=50"
  echo "  Restore with:"
  echo "    CORRECT_URL=\$(echo -n 'postgresql://vigilzero:vigilzero_pass@vigilzero-postgres:5432/vigilzero' | base64 -w0)"
  echo "    kubectl patch secret vigilzero-secret -n ${NS} --type='json' \"
  echo "      -p="[{\"op\":\"replace\",\"path\":\"/data/DATABASE_URL\",\"value\":\"\${CORRECT_URL}\"}]""
  echo "    kubectl rollout restart deployment/vigilzero-api -n ${NS}"
  ;;

# ── Incident 2: Tight memory limit → OOMKilled ──────────────────────────────
--break-oom)
  echo "[vigilzero simulate] Applying 20Mi memory limit to vigilzero-worker → triggers OOMKilled..."
  kubectl patch deployment vigilzero-worker -n "$NS" --type='json' -p='[
    {"op":"replace","path":"/spec/template/spec/containers/0/resources/limits/memory","value":"20Mi"}
  ]'
  echo "[vigilzero simulate] ✅ Incident 2 injected."
  echo ""
  echo "  Observe with:   kubectl get pods -n ${NS} -w"
  echo "  Check reason:   kubectl describe pod -n ${NS} -l app=vigilzero-worker | grep -A5 'Last State'"
  echo "  Restore with:"
  echo "    kubectl patch deployment vigilzero-worker -n ${NS} --type='json' \"
  echo "      -p='[{"op":"replace","path":"/spec/template/spec/containers/0/resources/limits/memory","value":"128Mi"}]'"
  ;;

# ── Incident 3: Service selector mismatch → worker cannot reach postgres ─────
--break-dns)
  echo "[vigilzero simulate] Breaking vigilzero-postgres Service selector (misspelled label)..."
  kubectl patch service vigilzero-postgres -n "$NS" --type='json' -p='[
    {"op":"replace","path":"/spec/selector/app","value":"vigilzero-postgres-BROKEN"}
  ]'
  echo "[vigilzero simulate] ✅ Incident 3 injected."
  echo ""
  echo "  Observe with:   kubectl get endpoints vigilzero-postgres -n ${NS}"
  echo "  Worker logs:    kubectl logs -n ${NS} -l app=vigilzero-worker --tail=50"
  echo "  Debug inside:   kubectl exec -it -n ${NS} deploy/vigilzero-worker -- sh"
  echo "                  nslookup vigilzero-postgres"
  echo "  Restore with:"
  echo "    kubectl patch service vigilzero-postgres -n ${NS} --type='json' \"
  echo "      -p='[{"op":"replace","path":"/spec/selector/app","value":"vigilzero-postgres"}]'"
  ;;

# ── Incident 4: DB connection exhaustion → /health 503 ───────────────────────
--break-db)
  echo "[vigilzero simulate] Lowering PostgreSQL max_connections to 2 via env override..."
  kubectl patch deployment vigilzero-postgres -n "$NS" --type='json' -p='[
    {"op":"add","path":"/spec/template/spec/containers/0/args","value":["-c","max_connections=2"]}
  ]'
  echo "[vigilzero simulate] ✅ Incident 4 injected."
  echo ""
  echo "  Observe with:   curl http://localhost:30090/health"
  echo "  API logs:       kubectl logs -n ${NS} -l app=vigilzero-api --tail=50"
  echo "  DB stats:       kubectl exec -it -n ${NS} deploy/vigilzero-postgres -- \"
  echo "                    psql -U vigilzero -c 'SELECT count(*) FROM pg_stat_activity;'"
  echo "  Restore with:"
  echo "    kubectl patch deployment vigilzero-postgres -n ${NS} --type='json' \"
  echo "      -p='[{"op":"remove","path":"/spec/template/spec/containers/0/args"}]'"
  ;;

*)
  usage
  ;;
esac
