"""Operations shared by the GUI, the CLI and `serve`. No printing, no Qt."""
import http.client
import ipaddress
import json
import os
import socket
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing

from . import auditor, checks, db, scanner, scope

DEFAULT_INTERVAL = 60
MIN_INTERVAL, MAX_INTERVAL = 5, 86400
DEFAULT_WORKERS = 64


def validate_target(host, port, path="/", interval_s=None):
    """Raise ValueError with a readable message if a target cannot be saved."""
    try:
        ipaddress.ip_address(host)
    except ValueError:
        if not scope.is_valid_hostname(host.lower().rstrip(".")):
            raise ValueError(f"not a valid host name or IP address: {host!r}") from None
    if not 1 <= port <= 65535:
        raise ValueError("port must be 1-65535")
    if not path.startswith("/") or any(c.isspace() or not c.isprintable() or ord(c) > 126 for c in path):
        raise ValueError("path must start with / and contain no spaces or special characters")
    if interval_s is not None and not MIN_INTERVAL <= interval_s <= MAX_INTERVAL:
        raise ValueError(f"interval must be {MIN_INTERVAL}-{MAX_INTERVAL} seconds")


# --- webhook ----------------------------------------------------------------

def webhook_config(con, data):
    """Return (url, problem). A URL with a problem is reported but must not be used."""
    url = db.get_setting(con, "webhook_url").strip()
    if not url:
        path = data / "webhook.txt"
        url = path.read_text("utf-8-sig", errors="replace").strip() if path.exists() else ""
    url = url or os.environ.get("VIGILZERO_WEBHOOK_URL", "").strip()
    if not url:
        return "", None
    try:
        return checks.validate_webhook_url(url), None
    except ValueError as e:
        return url, str(e)


def send_test_alert(data, cancel=None):
    """Return (sent, status text)."""
    with closing(db.connect(data)) as con:
        url, problem = webhook_config(con, data)
        if not url:
            return False, "not configured"
        if problem:
            return False, problem
        sent, status = _deliver(url, "TEST", "vigilzero", "webhook", True, "Test alert from vigilzero", cancel)
        db.add_alert(con, "vigilzero", "webhook", "TEST", sent, status)
    return sent, status


def _deliver(url, event, host, kind, ok, line, cancel):
    try:
        return checks.send_webhook(url, event, host, kind, ok, line, cancel=cancel)
    except (OSError, ValueError, http.client.HTTPException) as e:
        return False, str(e)
    except scope.Cancelled:
        return False, "stopped before delivery"


def _alert_on_transition(con, data, host, kind, state, prev_ok, ok, line, cancel):
    """Return a warning text if an alert was due but not delivered."""
    if kind == "baseline" or state == "ERROR":
        return None
    if not ok and prev_ok is not False:
        event = "ALERT"
    elif ok and prev_ok is False:
        event = "RECOVERY"
    else:
        return None
    url, problem = webhook_config(con, data)
    if not url:
        db.add_alert(con, host, kind, event, False, "no webhook configured")
        return None
    sent, status = (False, problem) if problem else _deliver(url, event, host, kind, ok, line, cancel)
    db.add_alert(con, host, kind, event, sent, status)
    return None if sent else f"webhook warning ({host} {kind}): {status}"


# --- running checks ---------------------------------------------------------

def _execute(con, t, kind, ip, ports, allow, cancel):
    """Return (result dictionary, passed)."""
    workers = db.get_int(con, "workers", DEFAULT_WORKERS)
    if kind == "check":
        out = dict(checks.uptime(t, ip, cancel=cancel))
        return out, out["up"]
    if kind == "audit":
        page = {"host": t["host"], "port": t["port"], "path": t["path"] or "/", "https": bool(t["https"])}
        report = auditor.audit(page, allow, cancel)
        db.save_audit(con, report)
        out = {"grade": report["grade"], "score": report["score"], "url": report["final_url"], "findings": auditor.counts(report)}
        if report["tls"]:
            out.update(cert_days=report["tls"]["days"], cert_trusted=report["tls"]["trusted"])
        return out, auditor.passed(report)
    if kind == "baseline":
        snap, _ = scanner.scan_host(ip, ports or scanner.QUICK, t["host"], workers=workers, cancel=cancel)
        db.save_scan(con, t["host"], snap)
        db.save_baseline(con, t["host"], snap)
        return {"ports_scanned": len(snap["scanned"]), "open": snap["open"]}, True
    base = db.get_baseline(con, t["host"])
    if not base:
        raise ValueError("no baseline yet (use: vigilzero baseline)")
    snap, changes = scanner.scan_host(ip, base["scanned"], t["host"], base, workers, cancel)
    db.save_scan(con, t["host"], snap)
    return changes, not any(changes.values())


# --- interactive auditing ---------------------------------------------------

def audit_url(data, url, cancel=None):
    """Audit any authorized URL and store the report. Returns the report."""
    page = auditor.parse_url(url)
    allow, _ = scope.load_allow(data)
    try:
        report = auditor.audit(page, allow, cancel)
    except http.client.HTTPException as e:
        raise OSError(f"the server did not send a valid HTTP answer ({type(e).__name__})") from e
    with closing(db.connect(data)) as con:
        db.save_audit(con, report)
    return report


# --- interactive scanning ---------------------------------------------------

def _workers(con, workers):
    return workers or db.get_int(con, "workers", DEFAULT_WORKERS)


def discover(data, text, workers=None, cancel=None, progress=None):
    """Find live hosts in an authorized IP, CIDR range or host name, and store them."""
    allow, _ = scope.load_allow(data)
    ips = scope.expand(text, allow, cancel=cancel)
    with closing(db.connect(data)) as con:
        found = scanner.discover(ips, _workers(con, workers), cancel, progress)
        db.save_hosts(con, found)
    return found


def scan_host(data, host, ports, workers=None, cancel=None, progress=None):
    """Scan one authorized host and store the result. Returns (snapshot, drift or None if there is no baseline)."""
    host = host.strip()
    if "/" in host:
        raise ValueError("choose one host to scan, or use Discover for a range")
    allow, _ = scope.load_allow(data)
    ip = scope.expand(host, allow, cancel=cancel)[0]
    with closing(db.connect(data)) as con:
        base = db.get_baseline(con, host)
        snap, changes = scanner.scan_host(ip, ports, host, base, _workers(con, workers), cancel, progress)
        db.save_scan(con, host, snap)
    return snap, changes


def last_scan(data, host):
    """Return (snapshot or None, drift or None, baseline or None) from storage."""
    with closing(db.connect(data)) as con:
        snap, base = db.last_scan(con, host), db.get_baseline(con, host)
    return snap, scanner.drift(base, snap) if snap and base else None, base


def save_baseline(data, host, snap, accept=False):
    """Store a scan as the baseline. accept=True keeps the old baseline for ports the scan did not cover."""
    with closing(db.connect(data)) as con:
        base = db.get_baseline(con, host) if accept else None
        db.save_baseline(con, host, scanner.merge(base, snap) if base else snap)


def run_one(data, t, kind, ports=None, cancel=None):
    """Run one check on one target and store it.

    Returns {host, kind, state, ok, line, warnings}, or None if the check does not apply or the target is gone.
    Raises scope.Cancelled, storing nothing.
    """
    if kind == "audit" and t["tcp"]:
        return None
    allow, problems = scope.load_allow(data)
    warnings = [f"allow.txt line {n} skipped: {msg}" for n, msg in problems]
    with closing(db.connect(data)) as con:
        host, is_check, latency = t["host"], kind == "check", None
        try:
            try:
                ip = scope.resolve(host, allow, cancel=cancel)
            except (socket.gaierror, TimeoutError) as e:
                # A name that used to work and stopped resolving is an outage; one that never did is a setup error.
                if not (is_check and db.has_real_result(con, host, kind)):
                    raise ValueError(f"cannot resolve {host}: {e}") from e
                out, ok, state = {"up": False, "detail": "DNS lookup failed"}, False, "DOWN"
            else:
                out, ok = _execute(con, t, kind, ip, ports, allow, cancel)
                latency = out.pop("latency_ms", None)
                state = ("UP" if ok else "DOWN") if is_check else ("OK" if ok else "FAIL")
        except (OSError, http.client.HTTPException) as e:  # before ValueError: some TLS errors are both
            out, ok, state = {"error": str(e) or type(e).__name__}, False, "DOWN" if is_check else "FAIL"
        except ValueError as e:
            out, ok, state = {"error": str(e)}, False, "ERROR"
        line = f"{'OK' if ok else 'ERROR' if state == 'ERROR' else 'FAIL'} {json.dumps(out)}"
        prev_ok = db.record(con, host, kind, state, ok, line, latency)
        if prev_ok == "gone":
            return None
        warning = _alert_on_transition(con, data, host, kind, state, prev_ok, ok, line, cancel)
        if warning:
            warnings.append(warning)
    return {"host": host, "kind": kind, "state": state, "ok": ok, "line": line, "warnings": warnings}


class Monitor:
    """Background scheduler. Each enabled target runs on its own interval or the global one."""

    def __init__(self, data, kinds=("check",), interval=None, on_result=None, on_error=None, workers=8):
        self.data, self.kinds, self.interval = data, kinds, interval
        self.on_result = on_result or (lambda result: None)
        self.on_error = on_error or (lambda message: None)
        self._workers = workers
        self._cancel = threading.Event()
        self._lock = threading.Lock()
        self._busy = set()
        self._due = {}
        self._thread = None

    @property
    def running(self):
        return self._thread is not None and self._thread.is_alive()

    @property
    def active(self):
        with self._lock:
            return len(self._busy)

    def start(self):
        if self.running:
            return
        self._cancel = threading.Event()
        self._due.clear()
        self._thread = threading.Thread(target=self._loop, args=(self._cancel,), daemon=True, name="vigilzero-monitor")
        self._thread.start()

    def request_stop(self):
        """Ask for a stop without waiting."""
        self._cancel.set()

    def stop(self, timeout=5.0):
        """Stop and wait. Returns True once every worker has ended."""
        self._cancel.set()
        if self._thread is not None:
            self._thread.join(timeout)
        return not self.running

    def _loop(self, cancel):
        next_purge = 0.0
        pool = ThreadPoolExecutor(self._workers, thread_name_prefix="vigilzero-check")
        try:
            while not cancel.is_set():
                try:
                    with closing(db.connect(self.data)) as con:
                        targets = [dict(t) for t in db.get_targets(con) if t["enabled"]]
                        default = self.interval or db.get_int(con, "interval", DEFAULT_INTERVAL)
                        if time.monotonic() >= next_purge:
                            next_purge = time.monotonic() + 3600
                            db.purge_history(con, db.get_int(con, "retention_days", 0))
                    self._submit(pool, targets, max(MIN_INTERVAL, default), cancel)
                except Exception as e:
                    self.on_error(f"scheduler: {e}")
                cancel.wait(1.0)
        finally:
            pool.shutdown(wait=True, cancel_futures=True)
            with self._lock:
                self._busy.clear()

    def _submit(self, pool, targets, default, cancel):
        clock = time.monotonic()
        for t in targets:
            for kind in self.kinds:
                if (kind == "scan" and not t["has_baseline"]) or (kind == "audit" and t["tcp"]):
                    continue
                key = (t["host"], kind)
                with self._lock:
                    if key in self._busy or self._due.get(key, 0) > clock:
                        continue
                    self._busy.add(key)
                self._due[key] = clock + (t["interval_s"] or default)
                pool.submit(self._run, t, kind, key, cancel)

    def _run(self, t, kind, key, cancel):
        try:
            result = run_one(self.data, t, kind, cancel=cancel)
            if result:
                self.on_result(result)
        except scope.Cancelled:
            pass
        except Exception as e:
            self.on_error(f"{kind} {t['host']}: {e}")
        finally:
            with self._lock:
                self._busy.discard(key)
