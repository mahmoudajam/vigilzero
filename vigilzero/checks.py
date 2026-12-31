"""Uptime checks, port probes, HTTP/TLS transport and webhook delivery. No database, no printing."""
import errno
import http.client
import ipaddress
import json
import select
import socket
import ssl
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor

from .scope import (  # noqa: F401  (re-exported for existing callers)
    PRIVATE,
    Cancelled,
    _split_allow,
    parse_allow_text,
    resolve,
    run_bounded,
)

CHECK_DEADLINE = 15.0
FETCH_DEADLINE = 5.0
WEBHOOK_DEADLINE = 10.0
_POLL = 0.1


def _stop_if(cancel):
    if cancel is not None and cancel.is_set():
        raise Cancelled()


def _connect_error(code):
    # OSError picks the matching subclass, such as ConnectionRefusedError.
    return OSError(code, "connection refused" if code == errno.ECONNREFUSED else "connect failed")


def connect(ip, port, timeout, cancel=None):
    """TCP connect that notices cancel while waiting."""
    family = socket.AF_INET6 if ":" in ip else socket.AF_INET
    sock = socket.socket(family, socket.SOCK_STREAM)
    try:
        sock.setblocking(False)
        code = sock.connect_ex((ip, port))
        if code not in (0, errno.EINPROGRESS, errno.EWOULDBLOCK, getattr(errno, "WSAEWOULDBLOCK", 0)):
            raise _connect_error(code)
        end = time.monotonic() + timeout
        while True:
            _stop_if(cancel)
            left = end - time.monotonic()
            if left <= 0:
                raise TimeoutError("connect timed out")
            # Windows reports a failed connect through the third set, POSIX through the second.
            _, writable, failed = select.select([], [sock], [sock], min(_POLL, left))
            if writable or failed:
                break
        code = sock.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)
        if code:
            raise _connect_error(code)
        sock.settimeout(timeout)
        return sock
    except BaseException:
        sock.close()
        raise


class _Guard:
    """Shut a socket down when the deadline passes or cancel is set, however slowly the peer sends."""

    def __init__(self, sock, seconds, cancel=None):
        self.sock, self.seconds, self.cancel = sock, seconds, cancel
        self.reason = None
        self._done = threading.Event()
        self._thread = threading.Thread(target=self._watch, daemon=True, name="vigilzero-guard")

    def _watch(self):
        end = time.monotonic() + self.seconds
        while not self._done.wait(_POLL):
            if self.cancel is not None and self.cancel.is_set():
                self.reason = "cancel"
            elif time.monotonic() >= end:
                self.reason = "deadline"
            else:
                continue
            try:
                # Call the plain method: SSLSocket.shutdown would drop TLS state another thread is using.
                socket.socket.shutdown(self.sock, socket.SHUT_RDWR)
            except OSError:
                pass
            return

    def __enter__(self):
        self._thread.start()
        return self

    def __exit__(self, kind, error, tb):
        self._done.set()
        self._thread.join()
        if self.reason == "cancel":
            raise Cancelled() from error
        if self.reason == "deadline" and error is not None:
            raise TimeoutError(f"no complete answer within {self.seconds:g}s") from error
        return False


def port_state(ip, port, timeout=3.0, cancel=None):
    # 3s: Windows can take about 2s to report a refused connection
    try:
        connect(ip, port, timeout, cancel).close()
        return "open"
    except ConnectionRefusedError:
        return "closed"
    except OSError:
        return "filtered"


def scan(ip, ports, workers=64, cancel=None, progress=None):
    def probe(port):
        state = port_state(ip, port, cancel=cancel)
        if progress:
            progress(port, state)
        return state

    pool = ThreadPoolExecutor(max(1, min(128, workers)))
    try:
        futures = {p: pool.submit(probe, p) for p in ports}
        return {p: f.result() for p, f in futures.items()}
    finally:
        pool.shutdown(wait=True, cancel_futures=True)


class _TLSConnection(http.client.HTTPConnection):
    default_port = 443


def _wrap_tls(sock, ctx, host, guard):
    tls = ctx.wrap_socket(sock, server_hostname=host, do_handshake_on_connect=False)
    guard.sock = tls
    try:
        tls.do_handshake()
    except BaseException:
        tls.close()
        raise
    return tls


def _unverified():
    ctx = ssl.create_default_context()
    ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
    return ctx


def exchange(t, ip, timeout=FETCH_DEADLINE, cancel=None, headers=None, body_cap=0, ctx=None):
    """One GET to the checked IP. No redirects, no proxy, at most body_cap bytes of body.

    Returns {status, headers: [(lower-case name, value)], body, der, tls_version, ms}.
    """
    start = time.monotonic()
    sock = connect(ip, t["port"], timeout, cancel)
    conn, der, version, body = None, None, None, b""
    try:
        with _Guard(sock, max(0.1, timeout - (time.monotonic() - start)), cancel) as guard:
            if t["https"]:
                sock = _wrap_tls(sock, ctx or _unverified(), t["host"], guard)
                der, version = sock.getpeercert(binary_form=True), sock.version()
            conn = (_TLSConnection if t["https"] else http.client.HTTPConnection)(t["host"], t["port"], timeout=timeout)
            conn.sock = sock
            sent = time.monotonic()
            conn.request("GET", t["path"], headers={"User-Agent": "vigilzero", **(headers or {})})
            r = conn.getresponse()
            ms = round((time.monotonic() - sent) * 1000)
            try:
                while len(body) < body_cap and (chunk := r.read1(body_cap - len(body))):
                    body += chunk
            except (OSError, http.client.HTTPException):
                pass  # the headers are complete; a partial body is still useful
            found = [(k.lower(), v) for k, v in r.getheaders()]
            r.close()
            return {"status": r.status, "headers": found, "body": body, "der": der, "tls_version": version, "ms": ms}
    finally:
        if conn is not None:
            conn.close()
        sock.close()


def fetch(t, ip, timeout=FETCH_DEADLINE, cancel=None):
    """Return (status, headers, certificate, ms) of one GET."""
    r = exchange(t, ip, timeout, cancel)
    return r["status"], dict(r["headers"]), r["der"], r["ms"]


def handshake(t, ip, ctx, cancel=None):
    """Complete one TLS handshake with the given settings, or raise OSError."""
    sock = connect(ip, t["port"], FETCH_DEADLINE, cancel)
    try:
        with _Guard(sock, FETCH_DEADLINE, cancel) as guard:
            sock = _wrap_tls(sock, ctx, t["host"], guard)
    finally:
        sock.close()


def trust_error(t, ip, cancel=None):
    """Why this PC does not trust the certificate chain, or None if it does. The host name is not compared."""
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    try:
        handshake(t, ip, ctx, cancel)
        return None
    except ssl.SSLCertVerificationError as e:
        return e.verify_message or "verification failed"
    except OSError as e:
        return f"could not be verified: {e}"


def uptime(t, ip, attempts=3, cancel=None):
    """Down only if every attempt fails."""
    end = time.monotonic() + CHECK_DEADLINE
    detail = "no attempt finished"
    for n in range(attempts):
        left = min(FETCH_DEADLINE, end - time.monotonic())
        if left < 0.5:
            break
        try:
            if t["tcp"]:
                start = time.monotonic()
                if port_state(ip, t["port"], min(3.0, left), cancel) == "open":
                    return {"up": True, "detail": "tcp open", "latency_ms": round((time.monotonic() - start) * 1000)}
                detail = "tcp not open"
            else:
                status, _, _, ms = fetch(t, ip, left, cancel)
                if status < 500:
                    return {"up": True, "detail": f"HTTP {status} in {ms}ms", "latency_ms": ms}
                detail = f"HTTP {status}"
        except (OSError, http.client.HTTPException) as e:
            detail = type(e).__name__
        if n + 1 < attempts:
            if cancel is None:
                time.sleep(n + 1)
            else:
                cancel.wait(n + 1)
                _stop_if(cancel)
    return {"up": False, "detail": detail}


# --- webhook ----------------------------------------------------------------

def _is_loopback(host):
    if host.lower() == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def validate_webhook_url(url: str) -> str:
    clean = url.strip()
    try:
        parsed = urllib.parse.urlparse(clean)
        host, _ = parsed.hostname, parsed.port  # reading port validates it
    except ValueError:
        raise ValueError("webhook URL is malformed") from None
    if parsed.scheme not in ("http", "https") or not host or any(c.isspace() for c in clean):
        raise ValueError("webhook URL must be an https:// URL without spaces")
    if "@" in parsed.netloc:
        raise ValueError("webhook URL must not contain a user name or password")
    if parsed.scheme == "http" and not _is_loopback(host):
        raise ValueError("webhook URL must use https:// (http:// is only allowed for this PC)")
    return clean


def mask_webhook_url(url: str) -> str:
    """Hide every part of the URL that could be a token."""
    try:
        parsed = urllib.parse.urlparse(url)
        netloc = parsed.netloc.rsplit("@", 1)[-1]
    except ValueError:
        return "***"
    parts = [p for p in parsed.path.split("/") if p]
    keep = 0
    if netloc.lower().endswith(("discord.com", "discordapp.com")) and "webhooks" in parts:
        keep = parts.index("webhooks") + 1
    elif netloc.lower() == "hooks.slack.com":
        keep = 1
    path = "".join(f"/{p}" for p in parts[:keep] + ["***"] * len(parts[keep:]))
    return f"{parsed.scheme}://{netloc}{path}{'?***' if parsed.query else ''}"


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None  # urllib then raises HTTPError with the 3xx status


def send_webhook(url, event, host, kind, ok, detail, timeout=5.0, cancel=None):
    clean = validate_webhook_url(url)
    netloc = urllib.parse.urlparse(clean).netloc.lower()
    detail = detail[:1000]
    summary = f"[vigilzero] {event}: {host} ({kind}) -> {'OK' if ok else 'FAIL'}"
    if "discord.com" in netloc or "discordapp.com" in netloc:
        payload = {
            "content": f"**{summary}**",
            "embeds": [{"title": f"{host} ({kind})", "description": detail, "color": 0x3FB950 if ok else 0xF85149}],
        }
    elif "hooks.slack.com" in netloc:
        payload = {"text": f"{summary}\n{detail}"}
    else:
        payload = {"event": event, "host": host, "kind": kind, "ok": ok, "detail": detail, "text": f"{summary} - {detail}"}

    req = urllib.request.Request(
        clean,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json", "User-Agent": "vigilzero"},
        method="POST",
    )

    def post():
        try:
            with urllib.request.build_opener(_NoRedirect).open(req, timeout=timeout) as resp:
                return 200 <= resp.status < 300, f"HTTP {resp.status}"
        except urllib.error.HTTPError as e:
            with e:
                return False, f"HTTP {e.code}"

    return run_bounded(post, WEBHOOK_DEADLINE, cancel)
