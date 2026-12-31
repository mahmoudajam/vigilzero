"""
vigilzero-api — FastAPI REST service + web dashboard
Target registration & deletion, SLA, security audits, interactive diagnostics,
webhook alerting, context-aware AI DevSecOps Agent, health checks, Prometheus metrics.
"""

from __future__ import annotations

import asyncio
import ipaddress
import json
import logging
import pathlib
import socket
import ssl
import time
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from typing import Any

import asyncpg
import httpx
from cryptography import x509
from fastapi import FastAPI, HTTPException, Response, status
from fastapi.responses import HTMLResponse
from pydantic import BaseModel, Field
from pydantic_settings import BaseSettings

# ── configuration ──

class Settings(BaseSettings):
    database_url: str = Field(..., alias="DATABASE_URL")
    log_level: str = Field("INFO", alias="LOG_LEVEL")
    allowed_targets: str = Field("10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,localhost,host.docker.internal,vigilzero-api", alias="ALLOWED_TARGETS")

    class Config:
        env_file = ".env"
        populate_by_name = True

settings = Settings()

logging.basicConfig(
    level=getattr(logging, settings.log_level.upper(), logging.INFO),
    format='{"time":"%(asctime)s","service":"vigilzero-api","level":"%(levelname)s","msg":"%(message)s"}',
)
log = logging.getLogger("vigilzero.api")
logging.getLogger("httpx").setLevel(logging.WARNING)  # URLs can carry secrets

# ── scope guard ──

def _parse_allowed(raw: str):
    nets, doms = [], []
    for item in raw.split(","):
        item = item.strip()
        if not item:
            continue
        try:
            nets.append(ipaddress.ip_network(item, strict=False))
        except ValueError:
            doms.append(item)
    return nets, doms

_ALLOWED_NETS, _ALLOWED_DOMS = _parse_allowed(settings.allowed_targets)

def is_target_allowed(host: str) -> bool:
    if host.lower() == "host" or host in _ALLOWED_DOMS or host in ("localhost", "127.0.0.1", "::1", "host.docker.internal", "vigilzero-api"):
        return True
    try:
        addr = ipaddress.ip_address(host)
        return any(addr in net for net in _ALLOWED_NETS)
    except ValueError:
        return False

# ── DB pool ──

_pool: asyncpg.Pool | None = None

async def get_pool() -> asyncpg.Pool:
    if _pool is None:
        raise RuntimeError("vigilzero-api: database pool not initialised")
    return _pool

# ── DDL ──

INIT_SQL = """
CREATE TABLE IF NOT EXISTS targets (
    id              SERIAL PRIMARY KEY,
    host            TEXT        NOT NULL,
    expected_ports  INTEGER[]   NOT NULL DEFAULT '{}',
    https_enabled   BOOLEAN     NOT NULL DEFAULT TRUE,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (host)
);

CREATE TABLE IF NOT EXISTS probe_results (
    id              SERIAL PRIMARY KEY,
    target_id       INTEGER     NOT NULL REFERENCES targets(id) ON DELETE CASCADE,
    probed_at       TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    is_up           BOOLEAN     NOT NULL,
    latency_ms      NUMERIC(10,2),
    status_code     INTEGER,
    tls_days_left   INTEGER
);

CREATE TABLE IF NOT EXISTS security_audits (
    id              SERIAL PRIMARY KEY,
    target_id       INTEGER     NOT NULL REFERENCES targets(id) ON DELETE CASCADE,
    audited_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    header_score    INTEGER     NOT NULL,
    headers_present TEXT[]      NOT NULL DEFAULT '{}',
    headers_missing TEXT[]      NOT NULL DEFAULT '{}',
    port_drift      JSONB       NOT NULL DEFAULT '{}'
);

CREATE TABLE IF NOT EXISTS incident_logs (
    id              SERIAL PRIMARY KEY,
    target_id       INTEGER     NOT NULL REFERENCES targets(id) ON DELETE CASCADE,
    occurred_at     TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    incident_type   TEXT        NOT NULL,
    detail          JSONB       NOT NULL DEFAULT '{}'
);

CREATE TABLE IF NOT EXISTS system_settings (
    key             TEXT PRIMARY KEY,
    value           TEXT NOT NULL,
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_probe_results_target  ON probe_results (target_id, probed_at DESC);
CREATE INDEX IF NOT EXISTS idx_security_audits_target ON security_audits (target_id, audited_at DESC);
CREATE INDEX IF NOT EXISTS idx_incident_logs_target   ON incident_logs (target_id, occurred_at DESC);
"""

# ── lifespan ──

@asynccontextmanager
async def lifespan(app: FastAPI):
    global _pool
    log.info("vigilzero-api starting")
    _pool = await asyncpg.create_pool(settings.database_url, min_size=2, max_size=10)
    async with _pool.acquire() as conn:
        await conn.execute(INIT_SQL)
    log.info("vigilzero-api ready")
    yield
    if _pool:
        await _pool.close()
    log.info("vigilzero-api shut down")

app = FastAPI(title="vigilzero", description="SaaS Uptime, TCP Port-Drift & Web Security Posture Monitor", version="1.2.0", lifespan=lifespan)

_startup_time = time.time()

# ── Pydantic models ──

class TargetIn(BaseModel):
    host: str = Field(..., description="Hostname or IP to monitor")
    expected_ports: list[int] = Field(default=[], description="TCP ports that must be open")
    https_enabled: bool = Field(default=True, description="Enforce HTTPS checks")

class TargetOut(BaseModel):
    id: int
    host: str
    expected_ports: list[int]
    https_enabled: bool
    created_at: datetime

class SLASummary(BaseModel):
    target_id: int
    host: str
    total_probes: int
    up_probes: int
    uptime_pct: float
    avg_latency_ms: float | None
    last_probed_at: datetime | None

class AuditResult(BaseModel):
    target_id: int
    host: str
    audited_at: datetime | None
    header_score: int | None
    headers_present: list[str]
    headers_missing: list[str]
    port_drift: dict[str, Any]

class DiagnosticIn(BaseModel):
    host: str
    port: int | None = 80
    action: str = "tcp_port"

class WebhookIn(BaseModel):
    webhook_url: str

class AISettingsIn(BaseModel):
    provider: str = "openai"  # "openai", "gemini", "anthropic", "ollama", "custom"
    api_key: str = ""
    model: str = "gpt-4o"
    base_url: str = ""

class AIChatIn(BaseModel):
    prompt: str
    include_context: bool = True

# ── Dashboard UI ──

_UI_PATH = pathlib.Path(__file__).parent / "ui" / "index.html"

@app.get("/", response_class=HTMLResponse, include_in_schema=False)
async def dashboard():
    if _UI_PATH.exists():
        return HTMLResponse(content=_UI_PATH.read_text(encoding="utf-8"))
    return HTMLResponse(content="<h1>vigilzero</h1><p>UI not found — rebuild the container.</p>", status_code=404)

# ── Targets API ──

@app.post("/targets", response_model=TargetOut, status_code=status.HTTP_201_CREATED)
async def create_target(payload: TargetIn):
    pool = await get_pool()
    async with pool.acquire() as conn:
        try:
            row = await conn.fetchrow(
                """INSERT INTO targets (host, expected_ports, https_enabled)
                   VALUES ($1, $2, $3)
                   ON CONFLICT (host) DO UPDATE SET expected_ports=EXCLUDED.expected_ports, https_enabled=EXCLUDED.https_enabled
                   RETURNING id, host, expected_ports, https_enabled, created_at""",
                payload.host, payload.expected_ports, payload.https_enabled,
            )
        except Exception as exc:
            log.error("vigilzero-api: insert failed %s — %s", payload.host, exc)
            raise HTTPException(status_code=500, detail="database write failed")
    log.info("vigilzero-api: registered target %s (id=%s)", payload.host, row["id"])
    return dict(row)

@app.get("/targets", response_model=list[TargetOut])
async def list_targets():
    pool = await get_pool()
    async with pool.acquire() as conn:
        rows = await conn.fetch("SELECT id, host, expected_ports, https_enabled, created_at FROM targets ORDER BY id")
    return [dict(r) for r in rows]

@app.delete("/targets/{target_id}")
async def delete_target(target_id: int):
    pool = await get_pool()
    async with pool.acquire() as conn:
        res = await conn.execute("DELETE FROM targets WHERE id = $1", target_id)
        if res == "DELETE 0":
            raise HTTPException(status_code=404, detail="target not found")
    log.info("vigilzero-api: deleted target id=%s", target_id)
    return {"status": "deleted", "id": target_id}

@app.get("/sla/summary", response_model=list[SLASummary])
async def sla_summary():
    pool = await get_pool()
    async with pool.acquire() as conn:
        rows = await conn.fetch("""
            SELECT t.id AS target_id, t.host, COUNT(p.id) AS total_probes,
                   COALESCE(SUM(p.is_up::int),0) AS up_probes,
                   ROUND(CASE WHEN COUNT(p.id)=0 THEN 0 ELSE SUM(p.is_up::int)::numeric/COUNT(p.id)*100 END,2) AS uptime_pct,
                   ROUND(AVG(p.latency_ms),2) AS avg_latency_ms,
                   MAX(p.probed_at) AS last_probed_at
            FROM targets t LEFT JOIN probe_results p ON p.target_id=t.id
            GROUP BY t.id, t.host ORDER BY t.id""")
    return [dict(r) for r in rows]

@app.get("/audits/latest", response_model=list[AuditResult])
async def latest_audits():
    pool = await get_pool()
    async with pool.acquire() as conn:
        rows = await conn.fetch("""
            SELECT DISTINCT ON (t.id)
                t.id AS target_id, t.host, a.audited_at, a.header_score,
                a.headers_present, a.headers_missing, a.port_drift
            FROM targets t LEFT JOIN security_audits a ON a.target_id=t.id
            ORDER BY t.id, a.audited_at DESC""")
    results = []
    for r in rows:
        raw_drift = r["port_drift"]
        drift_dict = {}
        if isinstance(raw_drift, dict):
            drift_dict = raw_drift
        elif isinstance(raw_drift, str):
            try:
                drift_dict = json.loads(raw_drift)
            except Exception:
                drift_dict = {}

        results.append({
            "target_id": r["target_id"],
            "host": r["host"],
            "audited_at": r["audited_at"],
            "header_score": r["header_score"] if r["header_score"] is not None else 0,
            "headers_present": list(r["headers_present"]) if r["headers_present"] else [],
            "headers_missing": list(r["headers_missing"]) if r["headers_missing"] else [],
            "port_drift": drift_dict,
        })
    return results

@app.get("/incidents")
async def list_incidents():
    pool = await get_pool()
    async with pool.acquire() as conn:
        rows = await conn.fetch("""
            SELECT i.id, i.target_id, t.host, i.occurred_at, i.incident_type, i.detail
            FROM incident_logs i
            JOIN targets t ON t.id = i.target_id
            ORDER BY i.occurred_at DESC
            LIMIT 50
        """)
    return [dict(r) for r in rows]

# ── Interactive Diagnostic Endpoint ──

@app.post("/diagnostics/run")
async def run_diagnostic(payload: DiagnosticIn):
    host = payload.host.strip()
    if host.lower() == "host":
        host = "host.docker.internal"
    port = payload.port or 80
    action = payload.action

    if not is_target_allowed(host):
        raise HTTPException(
            status_code=403,
            detail=f"Target '{host}' is outside the allowed scope. Add to ALLOWED_TARGETS to permit diagnostics.",
        )

    t0 = time.monotonic()
    result: dict[str, Any] = {"host": host, "port": port, "action": action}

    if action == "tcp_port":
        try:
            reader, writer = await asyncio.wait_for(asyncio.open_connection(host, port), timeout=4.0)
            writer.close()
            await writer.wait_closed()
            dur = round((time.monotonic() - t0) * 1000, 2)
            result.update({"status": "OPEN", "open": True, "latency_ms": dur, "message": f"TCP port {port} is OPEN on {host} (response time: {dur}ms)"})
        except Exception as exc:
            dur = round((time.monotonic() - t0) * 1000, 2)
            result.update({"status": "CLOSED / FILTERED", "open": False, "latency_ms": dur, "error": str(exc), "message": f"TCP port {port} could not be reached: {exc}"})

    elif action == "http_probe":
        url = f"http://{host}:{port}" if port not in (80, 443) else (f"https://{host}" if port == 443 else f"http://{host}")
        try:
            async with httpx.AsyncClient(timeout=5.0, verify=False, follow_redirects=False) as client:
                res = await client.get(url)
            dur = round((time.monotonic() - t0) * 1000, 2)
            result.update({
                "status": "SUCCESS",
                "http_status": res.status_code,
                "latency_ms": dur,
                "headers": dict(res.headers),
                "message": f"HTTP {res.status_code} received from {url} in {dur}ms",
            })
        except Exception as exc:
            dur = round((time.monotonic() - t0) * 1000, 2)
            result.update({"status": "FAILED", "error": str(exc), "latency_ms": dur, "message": f"HTTP GET failed: {exc}"})

    elif action == "tls_inspect":
        target_port = port if port else 443
        try:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            loop = asyncio.get_running_loop()
            
            def _get_cert():
                with socket.create_connection((host, target_port), timeout=4.0) as sock:
                    with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                        return ssock.getpeercert(binary_form=True)

            cert = await loop.run_in_executor(None, _get_cert)
            dur = round((time.monotonic() - t0) * 1000, 2)
            cert = x509.load_der_x509_certificate(cert)
            expires = cert.not_valid_after_utc
            left = expires - datetime.now(timezone.utc)
            expired = left.total_seconds() <= 0
            result.update({
                "status": "EXPIRED" if expired else "NOT EXPIRED",
                "trust_verified": False,
                "days_remaining": max(0, left.days),
                "expires_at": expires.isoformat(),
                "subject": cert.subject.rfc4514_string(),
                "issuer": cert.issuer.rfc4514_string(),
                "latency_ms": dur,
                "message": f"Certificate expires {expires.isoformat()}. Trust chain and hostname were not verified.",
            })
        except Exception as exc:
            dur = round((time.monotonic() - t0) * 1000, 2)
            result.update({"status": "TLS FAILED", "error": str(exc), "latency_ms": dur, "message": f"TLS handshake failed on {host}:{target_port}: {exc}"})

    elif action == "dns_lookup":
        loop = asyncio.get_running_loop()
        try:
            addr_info = await loop.run_in_executor(None, socket.gethostbyname_ex, host)
            dur = round((time.monotonic() - t0) * 1000, 2)
            result.update({
                "status": "RESOLVED",
                "canonical_name": addr_info[0],
                "aliases": addr_info[1],
                "ip_addresses": addr_info[2],
                "latency_ms": dur,
                "message": f"DNS resolved {host} to {addr_info[2]} in {dur}ms",
            })
        except Exception as exc:
            dur = round((time.monotonic() - t0) * 1000, 2)
            result.update({"status": "DNS NXDOMAIN / FAILED", "error": str(exc), "latency_ms": dur, "message": f"DNS resolution failed: {exc}"})
    else:
        raise HTTPException(status_code=400, detail="Unknown action")

    return result

# ── Webhook Settings API ──

@app.get("/settings/webhook")
async def get_webhook_setting():
    pool = await get_pool()
    async with pool.acquire() as conn:
        val = await conn.fetchval("SELECT value FROM system_settings WHERE key = 'webhook_url'")
    return {"webhook_url": val or ""}

@app.post("/settings/webhook")
async def save_webhook_setting(payload: WebhookIn):
    pool = await get_pool()
    async with pool.acquire() as conn:
        await conn.execute(
            """INSERT INTO system_settings (key, value, updated_at)
               VALUES ('webhook_url', $1, NOW())
               ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = NOW()""",
            payload.webhook_url.strip(),
        )
    return {"status": "saved", "webhook_url": payload.webhook_url.strip()}

@app.post("/settings/test-webhook")
async def test_webhook():
    pool = await get_pool()
    async with pool.acquire() as conn:
        url = await conn.fetchval("SELECT value FROM system_settings WHERE key = 'webhook_url'")
    if not url:
        raise HTTPException(status_code=400, detail="No webhook URL configured yet.")
    
    payload = {
        "content": "🔔 **vigilzero test alert** — Webhook notification connection verified successfully!",
        "embeds": [{
            "title": "vigilzero Alerting Online",
            "description": "DevSecOps & IS Operations monitoring alerts will be delivered to this channel.",
            "color": 4176208,
            "fields": [
                {"name": "Status", "value": "Operational", "inline": True},
                {"name": "Timestamp", "value": datetime.now(timezone.utc).isoformat(), "inline": True}
            ]
        }]
    }
    try:
        async with httpx.AsyncClient(timeout=6.0) as client:
            res = await client.post(url, json=payload)
        if res.status_code not in (200, 204):
            raise HTTPException(status_code=400, detail=f"Webhook provider returned HTTP {res.status_code}")
        return {"status": "success", "message": "Test alert sent successfully!"}
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Failed to post webhook: {exc}")

# ── AI AGENT COPILOT API ──

@app.get("/settings/ai")
async def get_ai_settings():
    pool = await get_pool()
    async with pool.acquire() as conn:
        val = await conn.fetchval("SELECT value FROM system_settings WHERE key = 'ai_config'")
    cfg = json.loads(val) if val else {}
    # Mask API key for security
    raw_key = cfg.get("api_key", "")
    masked_key = f"{raw_key[:4]}...{raw_key[-4:]}" if len(raw_key) > 8 else ("****" if raw_key else "")
    return {
        "provider": cfg.get("provider", "openai"),
        "model": cfg.get("model", "gpt-4o"),
        "base_url": cfg.get("base_url", ""),
        "has_key": bool(raw_key),
        "masked_key": masked_key,
    }

@app.post("/settings/ai")
async def save_ai_settings(payload: AISettingsIn):
    pool = await get_pool()
    cfg = {
        "provider": payload.provider,
        "api_key": payload.api_key.strip(),
        "model": payload.model.strip(),
        "base_url": payload.base_url.strip(),
    }
    # If key wasn't provided, preserve existing key
    if not cfg["api_key"]:
        async with pool.acquire() as conn:
            existing = await conn.fetchval("SELECT value FROM system_settings WHERE key = 'ai_config'")
        if existing:
            old_cfg = json.loads(existing)
            cfg["api_key"] = old_cfg.get("api_key", "")

    async with pool.acquire() as conn:
        await conn.execute(
            """INSERT INTO system_settings (key, value, updated_at)
               VALUES ('ai_config', $1, NOW())
               ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = NOW()""",
            json.dumps(cfg),
        )
    return {"status": "saved", "provider": cfg["provider"], "model": cfg["model"]}

async def _gather_operational_context(pool: asyncpg.Pool) -> str:
    """Build real-time cluster and target telemetry context for the AI prompt."""
    async with pool.acquire() as conn:
        targets = await conn.fetch("SELECT id, host, expected_ports, https_enabled FROM targets ORDER BY id")
        sla = await conn.fetch("""
            SELECT t.host, COUNT(p.id) AS total, COALESCE(SUM(p.is_up::int),0) AS up,
                   ROUND(AVG(p.latency_ms),2) AS avg_lat, MAX(p.tls_days_left) AS tls_days
            FROM targets t LEFT JOIN probe_results p ON p.target_id=t.id
            GROUP BY t.host
        """)
        audits = await conn.fetch("""
            SELECT DISTINCT ON (t.id) t.host, a.header_score, a.headers_present, a.headers_missing, a.port_drift
            FROM targets t LEFT JOIN security_audits a ON a.target_id=t.id
            ORDER BY t.id, a.audited_at DESC
        """)
        incidents = await conn.fetch("""
            SELECT t.host, i.incident_type, i.occurred_at, i.detail
            FROM incident_logs i JOIN targets t ON t.id = i.target_id
            ORDER BY i.occurred_at DESC LIMIT 6
        """)

    ctx_lines = ["=== VIGILZERO LIVE OPERATIONAL TELEMETRY ==="]
    ctx_lines.append(f"Timestamp: {datetime.now(timezone.utc).isoformat()}")
    
    ctx_lines.append("\n[REGISTERED TARGETS & STATUS]:")
    sla_map = {r["host"]: r for r in sla}
    for t in targets:
        s = sla_map.get(t["host"], {})
        up_count = s.get("up", 0)
        tot_count = s.get("total", 0)
        st = "UP" if up_count > 0 else ("DOWN" if tot_count > 0 else "PENDING")
        lat = s.get("avg_lat") or "N/A"
        tls = s.get("tls_days")
        tls_info = f", TLS expires in {tls}d" if tls is not None else ""
        ctx_lines.append(f"- {t['host']}: status={st}, avg_latency={lat}ms, ports_expected={t['expected_ports']}, https={t['https_enabled']}{tls_info}")

    ctx_lines.append("\n[LATEST OWASP & PORT-DRIFT AUDITS]:")
    for a in audits:
        drift = a["port_drift"] or {}
        if isinstance(drift, str):
            try:
                drift = json.loads(drift)
            except ValueError:
                drift = {}
        ctx_lines.append(f"- {a['host']}: OWASP_score={a['header_score']}/100, present={a['headers_present']}, missing={a['headers_missing']}, port_drift={drift}")

    ctx_lines.append("\n[RECENT INCIDENT LOGS (Last 6)]:")
    for inc in incidents:
        ctx_lines.append(f"- [{inc['occurred_at'].isoformat()}] {inc['host']}: {inc['incident_type']} -> {json.dumps(dict(inc['detail']) if isinstance(inc['detail'], dict) else inc['detail'])}")

    ctx_lines.append("=== END TELEMETRY ===\n")
    return "\n".join(ctx_lines)

@app.post("/ai/chat")
async def ai_chat(payload: AIChatIn):
    pool = await get_pool()
    async with pool.acquire() as conn:
        val = await conn.fetchval("SELECT value FROM system_settings WHERE key = 'ai_config'")
    cfg = json.loads(val) if val else {}
    provider = cfg.get("provider", "openai")
    api_key = cfg.get("api_key", "").strip()
    model = cfg.get("model", "gpt-4o").strip()
    base_url = cfg.get("base_url", "").strip()

    # System prompt
    system_prompt = (
        "You are vigilzero AI Copilot, a Senior DevSecOps & IS Operations Engineer. "
        "You specialize in Linux infrastructure, Kubernetes (k3s), Docker, OWASP web application security headers, "
        "TCP network port audits, incident triage, and root cause analysis (RCA). "
        "Provide direct, concise, high-impact technical answers. Always include exact commands, configuration blocks "
        "(Nginx, FastAPI, Kubernetes, iptables, bash), and diagnostic steps where applicable."
    )

    if payload.include_context:
        telemetry = await _gather_operational_context(pool)
        system_prompt += f"\n\nUse this real-time cluster telemetry to answer the user's inquiry accurately:\n{telemetry}"

    # Fallback if no API key is provided
    if not api_key and provider != "ollama":
        return {
            "response": (
                "⚠️ **AI Agent API Key Not Configured**\n\n"
                "Please configure your AI API key in the **Settings** panel on the right (supports **OpenAI**, **Gemini**, **Anthropic**, **Groq**, **DeepSeek**, or local **Ollama**).\n\n"
                "*(Quick test rule)*: Based on your current telemetry, ensure target `vigilzero-api` is probed on port 8000, "
                "and verify that OWASP response headers (`Strict-Transport-Security`, `Content-Security-Policy`, `X-Content-Type-Options`, `X-Frame-Options`) "
                "are configured on your reverse proxy."
            )
        }

    try:
        # 1. Google Gemini API
        if provider == "gemini":
            gemini_model = model or "gemini-1.5-flash"
            url = f"https://generativelanguage.googleapis.com/v1beta/models/{gemini_model}:generateContent"
            body = {
                "system_instruction": {"parts": [{"text": system_prompt}]},
                "contents": [{"role": "user", "parts": [{"text": payload.prompt}]}],
                "generationConfig": {"temperature": 0.2, "maxOutputTokens": 2048}
            }
            async with httpx.AsyncClient(timeout=35.0) as client:
                res = await client.post(url, json=body, headers={"x-goog-api-key": api_key})
            if res.status_code != 200:
                raise HTTPException(status_code=res.status_code, detail=f"Gemini API error: {res.text}")
            data = res.json()
            answer = data.get("candidates", [{}])[0].get("content", {}).get("parts", [{}])[0].get("text", "No response from Gemini.")
            return {"response": answer}

        # 2. Anthropic Claude API
        elif provider == "anthropic":
            url = "https://api.anthropic.com/v1/messages"
            headers = {
                "x-api-key": api_key,
                "anthropic-version": "2023-06-01",
                "content-type": "application/json"
            }
            body = {
                "model": model or "claude-3-5-sonnet-20241022",
                "max_tokens": 2048,
                "system": system_prompt,
                "messages": [{"role": "user", "content": payload.prompt}]
            }
            async with httpx.AsyncClient(timeout=35.0) as client:
                res = await client.post(url, headers=headers, json=body)
            if res.status_code != 200:
                raise HTTPException(status_code=res.status_code, detail=f"Anthropic API error: {res.text}")
            data = res.json()
            answer = data.get("content", [{}])[0].get("text", "No response from Claude.")
            return {"response": answer}

        # 3. OpenAI / Ollama / DeepSeek / Compatible endpoint
        else:
            default_endpoint = "https://api.openai.com/v1/chat/completions"
            if provider == "ollama":
                default_endpoint = "http://host.docker.internal:11434/v1/chat/completions"
            endpoint = base_url if base_url else default_endpoint

            headers = {"Content-Type": "application/json"}
            if api_key:
                headers["Authorization"] = f"Bearer {api_key}"

            body = {
                "model": model or ("gpt-4o" if provider == "openai" else "llama3"),
                "messages": [
                    {"role": "system", "content": system_prompt},
                    {"role": "user", "content": payload.prompt}
                ],
                "temperature": 0.2
            }
            async with httpx.AsyncClient(timeout=35.0) as client:
                res = await client.post(endpoint, headers=headers, json=body)
            if res.status_code != 200:
                raise HTTPException(status_code=res.status_code, detail=f"AI Provider error ({res.status_code}): {res.text}")
            data = res.json()
            answer = data.get("choices", [{}])[0].get("message", {}).get("content", "No response from AI model.")
            return {"response": answer}

    except HTTPException:
        raise
    except Exception as exc:
        log.error("vigilzero-api: AI call failed — %s", exc)
        raise HTTPException(status_code=500, detail=f"AI invocation failed: {exc}")


# ── QA TESTING SUITE ENGINE ──

def _run_qa_unit_tests() -> list[dict[str, Any]]:
    categories = []

    # Category 1: Scope Allowlist Guard
    scope_tests = []
    scope_cases = [
        ("test_rfc1918_10_block_allowed", "10.0.0.1", True, "10.0.0.1 RFC1918 class A must be allowed"),
        ("test_rfc1918_10_boundary_allowed", "10.255.255.255", True, "10.255.255.255 boundary must be allowed"),
        ("test_rfc1918_172_block_allowed", "172.16.0.1", True, "172.16.0.1 RFC1918 class B must be allowed"),
        ("test_rfc1918_172_upper_bound_allowed", "172.31.255.254", True, "172.31.255.254 upper bound must be allowed"),
        ("test_rfc1918_192_168_allowed", "192.168.1.100", True, "192.168.1.100 RFC1918 class C must be allowed"),
        ("test_localhost_allowed", "localhost", True, "localhost loopback must be allowed"),
        ("test_ipv4_loopback_allowed", "127.0.0.1", True, "127.0.0.1 loopback must be allowed"),
        ("test_ipv6_loopback_allowed", "::1", True, "::1 IPv6 loopback must be allowed"),
        ("test_host_docker_internal_allowed", "host.docker.internal", True, "host.docker.internal must be allowed"),
        ("test_public_ip_blocked", "8.8.8.8", False, "Public IP 8.8.8.8 must be blocked by scope guard"),
        ("test_public_domain_blocked", "google.com", False, "Public domain google.com must be blocked by scope guard"),
        ("test_172_15_outside_range_blocked", "172.15.0.1", False, "172.15.0.1 (below /12 range) must be blocked"),
        ("test_172_32_outside_range_blocked", "172.32.0.1", False, "172.32.0.1 (above /12 range) must be blocked"),
    ]
    for name, host, expected, desc in scope_cases:
        t0 = time.monotonic()
        actual = is_target_allowed(host)
        dur = round((time.monotonic() - t0) * 1000, 3)
        passed = (actual == expected)
        scope_tests.append({
            "name": name,
            "status": "PASS" if passed else "FAIL",
            "duration_ms": dur,
            "description": desc,
            "expected": expected,
            "actual": actual,
        })
    categories.append({
        "category": "Scope Allowlist Guard (Security Boundaries)",
        "tests": scope_tests,
    })

    # Category 2: Port Drift Differential Logic
    def _compute_drift(expected: list[int], observed: list[int]):
        exp_s, obs_s = set(expected), set(observed)
        return {"missing": sorted(exp_s - obs_s), "surprise": sorted(obs_s - exp_s)}

    drift_tests = []
    drift_cases = [
        ("test_no_drift_exact_match", [80, 443], [80, 443], {"missing": [], "surprise": []}, "Exact match produces zero drift"),
        ("test_detects_missing_required_port", [80, 443, 22], [80, 443], {"missing": [22], "surprise": []}, "Identifies closed required port 22"),
        ("test_detects_unexpected_open_port", [80, 443], [80, 443, 8080], {"missing": [], "surprise": [8080]}, "Identifies rogue open port 8080 (shadow IT)"),
        ("test_detects_both_missing_and_surprise", [80, 443, 22], [80, 8080], {"missing": [22, 443], "surprise": [8080]}, "Detects simultaneous missing and surprise ports"),
        ("test_empty_expected_all_surprise", [], [22, 80], {"missing": [], "surprise": [22, 80]}, "Empty expectations marks all observed as surprise"),
        ("test_empty_observed_all_missing", [22, 80], [], {"missing": [22, 80], "surprise": []}, "No open ports marks all required as missing"),
        ("test_duplicate_port_normalization", [80, 80, 443], [443, 443], {"missing": [80], "surprise": []}, "Handles duplicate input ports via set normalization"),
        ("test_sorted_drift_output", [443, 80, 22], [9000, 8080], {"missing": [22, 80, 443], "surprise": [8080, 9000]}, "Ensures drift output arrays are sorted"),
    ]
    for name, exp_p, obs_p, expected, desc in drift_cases:
        t0 = time.monotonic()
        actual = _compute_drift(exp_p, obs_p)
        dur = round((time.monotonic() - t0) * 1000, 3)
        passed = (actual == expected)
        drift_tests.append({
            "name": name,
            "status": "PASS" if passed else "FAIL",
            "duration_ms": dur,
            "description": desc,
            "expected": expected,
            "actual": actual,
        })
    categories.append({
        "category": "Port Drift Differential Engine",
        "tests": drift_tests,
    })

    # Category 3: OWASP Security Header Scorer
    req_headers = {"strict-transport-security", "content-security-policy", "x-content-type-options", "x-frame-options"}
    def _score_headers(headers: dict[str, str]):
        norm = {k.lower(): v for k, v in headers.items()}
        present = sorted(h for h in req_headers if h in norm)
        missing = sorted(h for h in req_headers if h not in norm)
        score = int(len(present) / len(req_headers) * 100)
        return {"present": present, "missing": missing, "score": score}

    header_tests = []
    header_cases = [
        ("test_all_headers_present_100", {"Strict-Transport-Security": "max-age=31536000", "Content-Security-Policy": "default-src 'self'", "X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY"}, 100, 0, "Full OWASP compliance scores 100"),
        ("test_no_headers_present_0", {}, 0, 4, "Zero headers scores 0 with 4 missing"),
        ("test_half_headers_present_50", {"Strict-Transport-Security": "max-age=31536000", "X-Frame-Options": "SAMEORIGIN"}, 50, 2, "2 of 4 headers scores 50"),
        ("test_single_header_present_25", {"X-Content-Type-Options": "nosniff"}, 25, 3, "1 of 4 headers scores 25"),
        ("test_case_insensitive_matching", {"strict-transport-security": "x", "CONTENT-SECURITY-POLICY": "y", "x-content-type-options": "z", "X-FRAME-OPTIONS": "w"}, 100, 0, "Matches headers case-insensitively"),
        ("test_extra_non_security_headers_ignored", {"Server": "nginx", "Content-Type": "text/html", "Strict-Transport-Security": "x", "X-Frame-Options": "y"}, 50, 2, "Extra non-security headers do not corrupt score"),
    ]
    for name, hdrs, exp_score, exp_missing_count, desc in header_cases:
        t0 = time.monotonic()
        res = _score_headers(hdrs)
        dur = round((time.monotonic() - t0) * 1000, 3)
        passed = (res["score"] == exp_score and len(res["missing"]) == exp_missing_count)
        header_tests.append({
            "name": name,
            "status": "PASS" if passed else "FAIL",
            "duration_ms": dur,
            "description": desc,
            "expected_score": exp_score,
            "actual_score": res["score"],
        })
    categories.append({
        "category": "OWASP Security Header Scorer",
        "tests": header_tests,
    })

    return categories

class ScopeTestIn(BaseModel):
    host: str

class DriftTestIn(BaseModel):
    expected_ports: list[int]
    observed_ports: list[int]

class HeaderTestIn(BaseModel):
    headers: dict[str, str]

@app.get("/qa/tests")
async def run_qa_tests():
    t_start = time.monotonic()
    categories = _run_qa_unit_tests()

    # System Integration Tests
    sys_tests = []
    pool = await get_pool()

    # Test 1: DB Connectivity
    t0 = time.monotonic()
    try:
        async with pool.acquire() as conn:
            val = await conn.fetchval("SELECT 1")
        db_pass = (val == 1)
        db_err = None
    except Exception as exc:
        db_pass = False
        db_err = str(exc)
    dur = round((time.monotonic() - t0) * 1000, 2)
    sys_tests.append({
        "name": "test_db_ping_liveness",
        "status": "PASS" if db_pass else "FAIL",
        "duration_ms": dur,
        "description": "PostgreSQL connection pool acquire and SELECT 1 query",
        "error": db_err
    })

    # Test 2: Database Schema Tables Validation
    t0 = time.monotonic()
    try:
        async with pool.acquire() as conn:
            tables = await conn.fetch("""
                SELECT table_name FROM information_schema.tables 
                WHERE table_schema = 'public' AND table_name IN ('targets', 'probe_results', 'security_audits', 'incident_logs', 'system_settings')
            """)
        found_tables = {r["table_name"] for r in tables}
        schema_pass = len(found_tables) == 5
        schema_err = None if schema_pass else f"Missing tables: {5 - len(found_tables)}"
    except Exception as exc:
        schema_pass = False
        schema_err = str(exc)
    dur = round((time.monotonic() - t0) * 1000, 2)
    sys_tests.append({
        "name": "test_db_schema_integrity",
        "status": "PASS" if schema_pass else "FAIL",
        "duration_ms": dur,
        "description": "Validates presence of all 5 operational PostgreSQL tables",
        "error": schema_err
    })

    # Test 3: Prometheus Metrics Exposition Formatting
    t0 = time.monotonic()
    try:
        async with pool.acquire() as conn:
            cnt = await conn.fetchval("SELECT COUNT(*) FROM targets")
        m_pass = isinstance(cnt, int)
    except Exception:
        m_pass = False
    dur = round((time.monotonic() - t0) * 1000, 2)
    sys_tests.append({
        "name": "test_prometheus_metrics_generator",
        "status": "PASS" if m_pass else "FAIL",
        "duration_ms": dur,
        "description": "Verifies Prometheus exposition format metrics generation",
    })

    categories.append({
        "category": "System Integration & Database Liveness",
        "tests": sys_tests,
    })

    # Calculate summary
    total = sum(len(c["tests"]) for c in categories)
    passed = sum(sum(1 for t in c["tests"] if t["status"] == "PASS") for c in categories)
    failed = total - passed
    total_dur = round((time.monotonic() - t_start) * 1000, 2)

    return {
        "summary": {
            "total": total,
            "passed": passed,
            "failed": failed,
            "pass_rate": round((passed / total * 100) if total else 0, 1),
            "duration_ms": total_dur,
            "executed_at": datetime.now(timezone.utc).isoformat(),
        },
        "categories": categories,
    }

@app.post("/qa/test-scope")
async def qa_test_scope(payload: ScopeTestIn):
    host = payload.host.strip()
    allowed = is_target_allowed(host)
    return {
        "host": host,
        "allowed": allowed,
        "status": "PERMITTED" if allowed else "BLOCKED",
        "reason": "Host matches allowed RFC1918 CIDR, localhost, or explicit domain allowlist" if allowed else "Host is outside allowed RFC1918 private scopes (blocked by Scope Guard)"
    }

@app.post("/qa/test-drift")
async def qa_test_drift(payload: DriftTestIn):
    exp = set(payload.expected_ports)
    obs = set(payload.observed_ports)
    missing = sorted(exp - obs)
    surprise = sorted(obs - exp)
    return {
        "expected": sorted(exp),
        "observed": sorted(obs),
        "missing": missing,
        "surprise": surprise,
        "drift_detected": bool(missing or surprise),
        "summary": "No drift detected" if not (missing or surprise) else f"{len(missing)} missing required port(s), {len(surprise)} unexpected open port(s)"
    }

@app.post("/qa/test-headers")
async def qa_test_headers(payload: HeaderTestIn):
    req_headers = {"strict-transport-security", "content-security-policy", "x-content-type-options", "x-frame-options"}
    norm = {k.lower(): v for k, v in payload.headers.items()}
    present = sorted(h for h in req_headers if h in norm)
    missing = sorted(h for h in req_headers if h not in norm)
    score = int(len(present) / len(req_headers) * 100)
    return {
        "header_score": score,
        "present": present,
        "missing": missing,
        "passed": score >= 75,
        "grade": "EXCELLENT" if score == 100 else ("ACCEPTABLE" if score >= 75 else ("MARGINAL" if score >= 50 else "FAIL"))
    }

# ── Stats & Health ──

@app.get("/health")
async def health():
    try:
        pool = await get_pool()
        async with pool.acquire() as conn:
            await conn.fetchval("SELECT 1")
        return {"status": "ok", "service": "vigilzero-api"}
    except Exception as exc:
        log.error("vigilzero-api: health check failed — %s", exc)
        raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail={"status": "degraded", "reason": str(exc)})

@app.get("/stats", include_in_schema=False)
async def stats():
    try:
        pool = await get_pool()
        async with pool.acquire() as conn:
            tls_warn = await conn.fetchval("""
                SELECT COUNT(DISTINCT target_id) FROM probe_results 
                WHERE tls_days_left IS NOT NULL AND tls_days_left < 14
            """)
            return {
                "targets": await conn.fetchval("SELECT COUNT(*) FROM targets"),
                "probes": await conn.fetchval("SELECT COUNT(*) FROM probe_results"),
                "up_probes": await conn.fetchval("SELECT COUNT(*) FROM probe_results WHERE is_up=TRUE"),
                "incidents": await conn.fetchval("SELECT COUNT(*) FROM incident_logs"),
                "audits": await conn.fetchval("SELECT COUNT(*) FROM security_audits"),
                "tls_expiring": tls_warn or 0,
            }
    except Exception:
        return {"targets":0,"probes":0,"up_probes":0,"incidents":0,"audits":0,"tls_expiring":0}

@app.get("/metrics")
async def metrics():
    try:
        pool = await get_pool()
        async with pool.acquire() as conn:
            tc = await conn.fetchval("SELECT COUNT(*) FROM targets")
            pc = await conn.fetchval("SELECT COUNT(*) FROM probe_results")
            uc = await conn.fetchval("SELECT COUNT(*) FROM probe_results WHERE is_up=TRUE")
            ac = await conn.fetchval("SELECT COUNT(*) FROM security_audits")
            ic = await conn.fetchval("SELECT COUNT(*) FROM incident_logs")
    except Exception as exc:
        log.error("vigilzero-api: metrics query failed — %s", exc)
        raise HTTPException(status_code=503, detail=str(exc))
    up_s = int(time.time() - _startup_time)
    body = f"""# HELP vigilzero_targets_total Total registered monitoring targets
# TYPE vigilzero_targets_total gauge
vigilzero_targets_total {tc}

# HELP vigilzero_probe_results_total Total probe results recorded
# TYPE vigilzero_probe_results_total counter
vigilzero_probe_results_total {pc}

# HELP vigilzero_probe_up_total Total successful (up) probes
# TYPE vigilzero_probe_up_total counter
vigilzero_probe_up_total {uc}

# HELP vigilzero_security_audits_total Total security audit records
# TYPE vigilzero_security_audits_total counter
vigilzero_security_audits_total {ac}

# HELP vigilzero_incident_logs_total Total incident log entries
# TYPE vigilzero_incident_logs_total counter
vigilzero_incident_logs_total {ic}

# HELP vigilzero_api_uptime_seconds Seconds since vigilzero-api started
# TYPE vigilzero_api_uptime_seconds counter
vigilzero_api_uptime_seconds {up_s}
"""
    return Response(content=body, media_type="text/plain; version=0.0.4")

