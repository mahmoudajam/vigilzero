#!/usr/bin/env bash
# vigilzero ops_check.sh — shift-handover diagnostic script
# Run this at the start of every shift to establish a baseline.
# Usage: ./scripts/ops_check.sh [VM_IP] [API_PORT]
set -euo pipefail

VM_IP="${1:-localhost}"
API_PORT="${2:-30090}"
API_BASE="http://${VM_IP}:${API_PORT}"
NS="vigilzero"

SEP="──────────────────────────────────────────────────────"

log()  { echo -e "\n[vigilzero ops_check] $*"; }
pass() { echo -e "  ✅  $*"; }
warn() { echo -e "  ⚠️   $*"; }
fail() { echo -e "  ❌  $*"; }

echo ""
echo "╔══════════════════════════════════════════════════════╗"
echo "║          vigilzero shift-handover diagnostic         ║"
echo "╚══════════════════════════════════════════════════════╝"
echo "  Timestamp : $(date -u '+%Y-%m-%dT%H:%M:%SZ')"
echo "  API target: ${API_BASE}"

# ── 1. VM resources ───────────────────────────────────────────────────────────
log "1/6  VM disk and memory usage"
echo "$SEP"
df -h / | awk 'NR==1 || /\/$/ {print "  " $0}'
free -h | awk 'NR==1 || /Mem:/ {print "  " $0}'

DISK_PCT=$(df / | awk 'NR==2 {gsub(/%/,""); print $5}')
MEM_FREE_PCT=$(free | awk '/Mem:/ {printf "%.0f", $4/$2*100}')

[ "$DISK_PCT" -ge 85 ] && warn "Disk usage at ${DISK_PCT}% — consider cleanup" || pass "Disk at ${DISK_PCT}%"
[ "$MEM_FREE_PCT" -le 10 ] && warn "Free memory only ${MEM_FREE_PCT}% — monitor OOMKill risk" || pass "Memory free ${MEM_FREE_PCT}%"

# ── 2. k3s / kubectl node health ─────────────────────────────────────────────
log "2/6  Kubernetes node health"
echo "$SEP"
if command -v kubectl &>/dev/null; then
  kubectl get nodes -o wide 2>&1 | sed 's/^/  /'
  NOT_READY=$(kubectl get nodes --no-headers 2>/dev/null | grep -v " Ready" | wc -l)
  [ "$NOT_READY" -gt 0 ] && fail "${NOT_READY} node(s) not Ready" || pass "All nodes Ready"
else
  warn "kubectl not found — is k3s / minikube installed?"
fi

# ── 3. Pod status and restart counts ─────────────────────────────────────────
log "3/6  Pod status in namespace: ${NS}"
echo "$SEP"
if command -v kubectl &>/dev/null; then
  kubectl get pods -n "$NS" -o wide 2>&1 | sed 's/^/  /'
  HIGH_RESTART=$(kubectl get pods -n "$NS" --no-headers 2>/dev/null \
    | awk '{if ($4+0 > 5) print $1 " restarts=" $4}')
  if [ -n "$HIGH_RESTART" ]; then
    fail "Pods with >5 restarts:\n${HIGH_RESTART}"
  else
    pass "No pods with excessive restarts"
  fi
else
  warn "kubectl not available — skipping pod checks"
fi

# ── 4. /health endpoint ───────────────────────────────────────────────────────
log "4/6  vigilzero-api /health"
echo "$SEP"
HTTP_CODE=$(curl -s -o /dev/null -w "%{http_code}" --max-time 5 "${API_BASE}/health" 2>/dev/null || echo "000")
if [ "$HTTP_CODE" = "200" ]; then
  pass "/health returned HTTP ${HTTP_CODE} — DB reachable"
else
  fail "/health returned HTTP ${HTTP_CODE} — API or DB may be degraded"
fi

# ── 5. /sla/summary ───────────────────────────────────────────────────────────
log "5/6  SLA summary"
echo "$SEP"
SLA_RESP=$(curl -s --max-time 5 "${API_BASE}/sla/summary" 2>/dev/null || echo "[]")
echo "  $SLA_RESP" | python3 -c "
import sys, json
data = json.load(sys.stdin)
if not data:
    print('  (no targets registered yet)')
for t in data:
    flag = '✅' if t.get('uptime_pct', 0) >= 99.0 else '⚠️ '
    print(f'  {flag} {t["host"]}: uptime={t.get("uptime_pct",0):.2f}%  avg_latency={t.get("avg_latency_ms") or "N/A"}ms')
" 2>/dev/null || echo "  (could not parse SLA response)"

# ── 6. /audits/latest ─────────────────────────────────────────────────────────
log "6/6  Latest security audits"
echo "$SEP"
AUDIT_RESP=$(curl -s --max-time 5 "${API_BASE}/audits/latest" 2>/dev/null || echo "[]")
echo "  $AUDIT_RESP" | python3 -c "
import sys, json
data = json.load(sys.stdin)
if not data:
    print('  (no audit data yet)')
for a in data:
    score = a.get('header_score', 0)
    flag  = '✅' if score >= 75 else ('⚠️ ' if score >= 50 else '❌')
    drift = a.get('port_drift', {})
    drift_flag = '' if not (drift.get('missing') or drift.get('surprise')) else ' | ⚠️  PORT DRIFT DETECTED'
    print(f'  {flag} {a["host"]}: header_score={score}/100{drift_flag}')
" 2>/dev/null || echo "  (could not parse audit response)"

echo ""
echo "╔══════════════════════════════════════════════════════╗"
echo "║          vigilzero ops_check complete                ║"
echo "╚══════════════════════════════════════════════════════╝"
echo ""
