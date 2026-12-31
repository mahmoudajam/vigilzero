import datetime as dt
import http.server
import io
import json
import socket
import ssl
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from vigilzero import auditor, checks, cli


def _start_http(handler_cls, ssl_ctx=None):
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
    if ssl_ctx:
        server.socket = ssl_ctx.wrap_socket(server.socket, server_side=True)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, server.server_port


class VigilzeroFeatureTests(unittest.TestCase):
    def test_parse_allow_text_and_hostname_scope(self):
        raw = """
        # authorized external IP and hostname
        198.51.100.10/32 # primary edge
        monitor.example.org
        """
        entries = checks.parse_allow_text(raw)
        self.assertEqual(entries, ["198.51.100.10/32", "monitor.example.org"])

        fake_public = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("203.0.113.50", 0))]
        with mock.patch("socket.getaddrinfo", return_value=fake_public):
            self.assertEqual(checks.resolve("monitor.example.org", entries), "203.0.113.50")
            with self.assertRaises(ValueError):
                checks.resolve("other.example.org", entries)

        for bad in ("10.0.0.0/99", "999.999.999.999", "10.0.0.999", "bad..host", "@invalid!"):
            with self.assertRaises(ValueError):
                checks.resolve("127.0.0.1", [bad])

    def test_http_and_tls_audit(self):
        class SecureHandler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(200)
                self.send_header("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'")
                self.send_header("X-Content-Type-Options", "nosniff")
                self.send_header("X-Frame-Options", "DENY")
                self.send_header("Strict-Transport-Security", "max-age=31536000")
                self.send_header("Referrer-Policy", "no-referrer")
                self.send_header("Permissions-Policy", "camera=()")
                self.send_header("Cross-Origin-Opener-Policy", "same-origin")
                self.end_headers()

            def version_string(self):
                return "test"

            def log_message(self, *args):
                pass

        srv, port = _start_http(SecureHandler)
        try:
            res = auditor.audit({"host": "127.0.0.1", "port": port, "path": "/", "https": False})
            self.assertEqual(res["score"], 100)
            self.assertTrue(auditor.passed(res))
            self.assertEqual(auditor.counts(res), {"INFO": 1})
        finally:
            srv.shutdown()
            srv.server_close()

        with tempfile.TemporaryDirectory() as tmp:
            key = ec.generate_private_key(ec.SECP256R1())
            name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "127.0.0.1")])
            now = dt.datetime.now(dt.timezone.utc)
            cert = (
                x509.CertificateBuilder()
                .subject_name(name)
                .issuer_name(name)
                .public_key(key.public_key())
                .serial_number(1)
                .not_valid_before(now - dt.timedelta(days=1))
                .not_valid_after(now + dt.timedelta(days=20, hours=1))
                .sign(key, hashes.SHA256())
            )
            pem = Path(tmp) / "cert.pem"
            pem.write_bytes(
                cert.public_bytes(serialization.Encoding.PEM)
                + key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
            )
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(pem)
            tls_srv, tls_port = _start_http(SecureHandler, ssl_ctx=ctx)
            try:
                res = auditor.audit({"host": "127.0.0.1", "port": tls_port, "path": "/", "https": True})
                self.assertEqual(res["tls"]["days"], 20)
                self.assertFalse(res["tls"]["trusted"])
                self.assertEqual({f["check"] for f in res["findings"]}, {"cert-expiry", "cert-trust", "cert-host", "hsts"})
                self.assertFalse(auditor.passed(res))
            finally:
                tls_srv.shutdown()
                tls_srv.server_close()

    def test_port_drift_opened_detected(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = ["--data-dir", tmp]
            with socket.socket() as s1:
                s1.bind(("127.0.0.1", 0))
                s1.listen(5)
                p1 = s1.getsockname()[1]

                # Reserve an unused ephemeral port p2, close it before baseline, then mock/reopen
                with socket.socket() as s2:
                    s2.bind(("127.0.0.1", 0))
                    p2 = s2.getsockname()[1]

                buf = io.StringIO()
                with redirect_stdout(buf):
                    self.assertEqual(cli.main(d + ["add", "127.0.0.1", "--tcp", "--port", str(p1)]), 0)
                    with mock.patch("vigilzero.checks.scan", return_value={p1: "open", p2: "closed"}):
                        self.assertEqual(cli.main(d + ["baseline", "--ports", f"{p1},{p2}"]), 0)
                    with mock.patch("vigilzero.checks.scan", return_value={p1: "open", p2: "open"}):
                        self.assertEqual(cli.main(d + ["scan"]), 1)
                    with mock.patch("vigilzero.checks.scan", return_value={p1: "open", p2: "closed"}):
                        self.assertEqual(cli.main(d + ["scan"]), 0)
                out = buf.getvalue()
                self.assertIn(f'"opened": [{p2}]', out)
                self.assertIn('scan     127.0.0.1: OK {"opened": [], "no_longer_open": {}}', out)

    def test_history_uptime_and_webhook_transitions(self):
        received = []

        class HookHandler(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                length = int(self.headers.get("Content-Length", "0"))
                received.append(json.loads(self.rfile.read(length).decode("utf-8")))
                self.send_response(204)
                self.end_headers()

            def log_message(self, *args):
                pass

        srv, hook_port = _start_http(HookHandler)
        try:
            with tempfile.TemporaryDirectory() as tmp:
                d = ["--data-dir", tmp]
                buf = io.StringIO()
                with redirect_stdout(buf):
                    self.assertEqual(cli.main(d + ["webhook", "ftp://bad"]), 1)
                    self.assertEqual(cli.main(d + ["webhook", f"http://127.0.0.1:{hook_port}/secret-token-123456"]), 0)
                    self.assertEqual(cli.main(d + ["webhook"]), 0)
                    self.assertEqual(cli.main(d + ["webhook", "--test"]), 0)
                    self.assertEqual(cli.main(d + ["add", "127.0.0.1", "--tcp", "--port", "80"]), 0)

                    outcomes = [
                        {"up": True, "detail": "tcp open"},
                        {"up": False, "detail": "tcp not open"},
                        {"up": False, "detail": "tcp not open"},
                        {"up": True, "detail": "tcp open"},
                    ]
                    with mock.patch("vigilzero.checks.uptime", side_effect=outcomes):
                        self.assertEqual(cli.main(d + ["check"]), 0)
                        self.assertEqual(cli.main(d + ["check"]), 1)
                        self.assertEqual(cli.main(d + ["check"]), 1)
                        self.assertEqual(cli.main(d + ["check"]), 0)

                    self.assertEqual(cli.main(d + ["history", "127.0.0.1", "--limit", "10"]), 0)

                    # Verify dashboard HTML + DNS-rebinding host guard
                    dash_srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), cli._make_handler(Path(tmp), 8000, 60))
                    # Rebind handler with actual bound port
                    actual_port = dash_srv.server_port
                    dash_srv.RequestHandlerClass = cli._make_handler(Path(tmp), actual_port, 60)
                    dash_thread = threading.Thread(target=dash_srv.serve_forever, daemon=True)
                    dash_thread.start()
                    try:
                        with urllib.request.urlopen(f"http://127.0.0.1:{actual_port}/", timeout=3) as resp:
                            html_body = resp.read().decode("utf-8")
                        self.assertIn("50.00%", html_body)
                        self.assertIn("2/4", html_body)
                        self.assertIn("webhook: configured", html_body)
                        self.assertNotIn("secret-token-123456", html_body)

                        bad_req = urllib.request.Request(f"http://127.0.0.1:{actual_port}/", headers={"Host": "evil.example"})
                        with self.assertRaises(urllib.error.HTTPError) as ctx:
                            urllib.request.urlopen(bad_req, timeout=3)
                        self.assertEqual(ctx.exception.code, 403)
                    finally:
                        dash_srv.shutdown()
                        dash_srv.server_close()

                    self.assertEqual(cli.main(d + ["remove", "127.0.0.1"]), 0)
                    self.assertEqual(cli.main(d + ["webhook", "--clear"]), 0)

                out = buf.getvalue()
                self.assertNotIn("secret-token-123456", out)
                self.assertIn("uptime   127.0.0.1: 50.00% (2/4 checks up)", out)
                self.assertEqual([r["event"] for r in received], ["TEST", "ALERT", "RECOVERY"])
        finally:
            srv.shutdown()
            srv.server_close()
