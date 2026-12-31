"""
vigilzero-worker — background probe daemon
Runs scheduled synthetic checks against allowlisted targets:
  - HTTP/HTTPS uptime + response latency
  - Concurrent TCP port audit (port-drift detection)
  - TLS certificate expiry countdown
  - Passive OWASP HTTP security-header audit
  - Dispatches Webhook alerts on incidents
  - Logs incidents and audit results to PostgreSQL + structured JSON stdout
"""

from __future__ import annotations

import asyncio
import ipaddress
import json
import logging
import os
import socket
import ssl
import time
from datetime import datetime, timezone
from typing import Any

import asyncpg
import httpx
from cryptography import x509
from dotenv import load_dotenv

load_dotenv()

# ── configuration ──

DATABASE_URL          = os.environ["DATABASE_URL"]
PROBE_INTERVAL        = int(os.getenv("PROBE_INTERVAL_SECONDS", "60"))
LATENCY_THRESHOLD_MS  = float(os.getenv("LATENCY_THRESHOLD_MS", "2000"))
LOG_LEVEL             = os.getenv("LOG_LEVEL", "INFO").upper()
ALLOWED_TARGETS_ENV   = os.getenv("ALLOWED_TARGETS", "10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,localhost,host.docker.internal,vigilzero-api")

logging.basicConfig(
    level=getattr(logging, LOG_LEVEL, logging.INFO),
    format='{"time":"%(asctime)s","service":"vigilzero-worker","level":"%(levelname)s","msg":"%(message)s"}',
)
log = logging.getLogger("vigilzero.worker")
logging.getLogger("httpx").setLevel(logging.WARNING)  # URLs can carry secrets

# ── scope guard ──

def _parse_allowed_targets(raw: str) -> tuple[list[ipaddress.IPv4Network], list[str]]:
    networks: list[ipaddress.IPv4Network] = []
    domains:  list[str] = []
    for entry in raw.split(","):
        entry = entry.strip()
        if not entry:
            continue
        try:
            networks.append(ipaddress.ip_network(entry, strict=False))
        except ValueError:
            domains.append(entry)
    return networks, domains

_ALLOWED_NETWORKS, _ALLOWED_DOMAINS = _parse_allowed_targets(ALLOWED_TARGETS_ENV)

def is_target_allowed(host: str) -> bool:
    """Safety scope guard — blocks any host outside the configured allowlist."""
    if host in _ALLOWED_DOMAINS or host in ("localhost", "127.0.0.1", "::1"):
        return True
    try:
        addr = ipaddress.ip_address(host)
        return any(addr in net for net in _ALLOWED_NETWORKS)
    except ValueError:
        return False

# ── port-drift ──

def compute_port_drift(expected: list[int], observed: list[int]) -> dict[str, list[int]]:
    expected_set = set(expected)
    observed_set = set(observed)
    return {
        "missing":  sorted(expected_set - observed_set),
        "surprise": sorted(observed_set - expected_set),
    }

async def probe_tcp_ports(host: str, ports: list[int], timeout: float = 3.0) -> list[int]:
    async def check_one(port: int) -> int | None:
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(host, port), timeout=timeout
            )
            writer.close()
            await writer.wait_closed()
            return port
        except Exception:
            return None

    results = await asyncio.gather(*[check_one(p) for p in ports])
    return [p for p in results if p is not None]

# ── TLS certificate check ──

def tls_days_remaining(host: str, port: int = 443, timeout: float = 5.0) -> int | None:
    try:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        with ctx.wrap_socket(
            socket.create_connection((host, port), timeout=timeout),
            server_hostname=host,
        ) as ssock:
            cert = ssock.getpeercert(binary_form=True)
            cert = x509.load_der_x509_certificate(cert)
            delta = cert.not_valid_after_utc - datetime.now(timezone.utc)
            return max(0, delta.days)
    except Exception as exc:
        log.warning("vigilzero-worker: TLS check failed for %s — %s", host, exc)
        return None

# ── OWASP security-header audit ──

REQUIRED_HEADERS = {
    "strict-transport-security",
    "content-security-policy",
    "x-content-type-options",
    "x-frame-options",
}

def score_security_headers(headers: dict[str, str]) -> dict[str, Any]:
    normalised = {k.lower(): v for k, v in headers.items()}
    present = sorted(h for h in REQUIRED_HEADERS if h in normalised)
    missing = sorted(h for h in REQUIRED_HEADERS if h not in normalised)
    score   = int(len(present) / len(REQUIRED_HEADERS) * 100)
    return {"present": present, "missing": missing, "score": score}

# ── HTTP probe ──

async def probe_http(host: str, https: bool) -> dict[str, Any]:
    scheme = "https" if https else "http"
    url    = f"{scheme}://{host}"
    start  = time.monotonic()
    try:
        async with httpx.AsyncClient(timeout=10.0, follow_redirects=False, verify=False) as client:
            resp = await client.get(url)
        latency_ms = (time.monotonic() - start) * 1000
        return {
            "is_up":      resp.status_code < 500,
            "latency_ms": round(latency_ms, 2),
            "status_code": resp.status_code,
            "headers":    dict(resp.headers),
        }
    except Exception as exc:
        latency_ms = (time.monotonic() - start) * 1000
        log.warning("vigilzero-worker: HTTP probe failed for %s — %s", host, exc)
        return {
            "is_up":      False,
            "latency_ms": round(latency_ms, 2),
            "status_code": None,
            "headers":    {},
        }

# ── Webhook Alert Dispatcher ──

async def dispatch_webhook_alert(pool: asyncpg.Pool, host: str, incident_type: str, details: dict):
    try:
        async with pool.acquire() as conn:
            url = await conn.fetchval("SELECT value FROM system_settings WHERE key = 'webhook_url'")
        if not url:
            return

        title_map = {
            "target_down": f"🚨 Service Outage: {host} is DOWN",
            "port_drift": f"⚠️ Port Drift Alert: {host}",
            "tls_expiring": f"🔒 TLS Expiration Warning: {host}",
        }
        color_map = {
            "target_down": 15158332,   # Red
            "port_drift": 16753920,    # Orange
            "tls_expiring": 16776960,  # Yellow
        }
        payload = {
            "content": f"**vigilzero Security & Uptime Alert**\nTarget `{host}` triggered event `{incident_type}`",
            "embeds": [{
                "title": title_map.get(incident_type, f"Alert: {incident_type}"),
                "description": f"Target: **{host}**\nEvent Details: ```json\n{json.dumps(details, indent=2)}\n```",
                "color": color_map.get(incident_type, 15158332),
                "footer": {"text": "vigilzero IS Operations"}
            }]
        }
        async with httpx.AsyncClient(timeout=5.0) as client:
            await client.post(url, json=payload)
    except Exception as exc:
        log.warning("vigilzero-worker: failed to send webhook alert: %s", exc)

# ── main probe cycle ──

async def run_probe_cycle(pool: asyncpg.Pool) -> None:
    async with pool.acquire() as conn:
        targets = await conn.fetch(
            "SELECT id, host, expected_ports, https_enabled FROM targets"
        )

    if not targets:
        log.info("vigilzero-worker: no targets registered — skipping probe cycle")
        return

    log.info("vigilzero-worker: starting probe cycle for %d target(s)", len(targets))

    for target in targets:
        tid  = target["id"]
        host = target["host"]
        https_enabled = target["https_enabled"]
        expected_ports: list[int] = list(target["expected_ports"] or [])

        # scope guard
        if not is_target_allowed(host):
            log.error("vigilzero-worker: BLOCKED — %s is outside allowed scope", host)
            continue

        http_result = await probe_http(host, https_enabled)

        tls_days = None
        if https_enabled:
            tls_days = await asyncio.to_thread(tls_days_remaining, host)
            if tls_days is not None and tls_days < 14:
                log.warning("vigilzero-worker: TLS certificate for %s expires in %d day(s)!", host, tls_days)

        all_candidate_ports = list(set(expected_ports + [80, 443, 22, 8080, 8443, 8000]))
        observed_open = await probe_tcp_ports(host, all_candidate_ports)
        drift = compute_port_drift(expected_ports, observed_open)
        header_audit = score_security_headers(http_result["headers"])

        if http_result["is_up"] and http_result["latency_ms"] > LATENCY_THRESHOLD_MS:
            log.warning("vigilzero-worker: HIGH LATENCY — %s (%.1fms)", host, http_result["latency_ms"])

        async with pool.acquire() as conn:
            await conn.execute(
                """
                INSERT INTO probe_results (target_id, is_up, latency_ms, status_code, tls_days_left)
                VALUES ($1, $2, $3, $4, $5)
                """,
                tid,
                http_result["is_up"],
                http_result["latency_ms"],
                http_result["status_code"],
                tls_days,
            )

            await conn.execute(
                """
                INSERT INTO security_audits (target_id, header_score, headers_present, headers_missing, port_drift)
                VALUES ($1, $2, $3, $4, $5::jsonb)
                """,
                tid,
                header_audit["score"],
                header_audit["present"],
                header_audit["missing"],
                json.dumps(drift),
            )

            # incidents & alerts
            if not http_result["is_up"]:
                await conn.execute(
                    "INSERT INTO incident_logs (target_id, incident_type, detail) VALUES ($1, $2, $3::jsonb)",
                    tid, "target_down", json.dumps({"latency_ms": http_result["latency_ms"]})
                )
                asyncio.create_task(dispatch_webhook_alert(pool, host, "target_down", {"latency_ms": http_result["latency_ms"]}))

            if drift["missing"] or drift["surprise"]:
                await conn.execute(
                    "INSERT INTO incident_logs (target_id, incident_type, detail) VALUES ($1, $2, $3::jsonb)",
                    tid, "port_drift", json.dumps(drift)
                )
                asyncio.create_task(dispatch_webhook_alert(pool, host, "port_drift", drift))

            if tls_days is not None and tls_days < 14:
                await conn.execute(
                    "INSERT INTO incident_logs (target_id, incident_type, detail) VALUES ($1, $2, $3::jsonb)",
                    tid, "tls_expiring", json.dumps({"days_remaining": tls_days})
                )
                asyncio.create_task(dispatch_webhook_alert(pool, host, "tls_expiring", {"days_remaining": tls_days}))

        log.info(
            "vigilzero-worker: probe complete — %s",
            json.dumps({
                "host": host, "is_up": http_result["is_up"], "latency_ms": http_result["latency_ms"],
                "tls_days_left": tls_days, "header_score": header_audit["score"], "port_drift": drift
            })
        )

    log.info("vigilzero-worker: probe cycle complete")

async def main() -> None:
    log.info("vigilzero-worker starting — probe interval %ds", PROBE_INTERVAL)
    pool = await asyncpg.create_pool(DATABASE_URL, min_size=1, max_size=5)
    while True:
        try:
            await run_probe_cycle(pool)
        except Exception as exc:
            log.error("vigilzero-worker: unhandled error — %s", exc, exc_info=True)
        await asyncio.sleep(PROBE_INTERVAL)

if __name__ == "__main__":
    asyncio.run(main())
