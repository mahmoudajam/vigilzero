import contextlib
import csv
import datetime as dt
import http.server
import io
import ipaddress
import json
import ssl
import tempfile
import threading
import time
import unittest
import warnings
from contextlib import closing
from pathlib import Path
from unittest import mock

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from tests.helpers import data_dir
from vigilzero import auditor, db, scope, service

GOOD = [
    ("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'"), ("X-Content-Type-Options", "nosniff"),
    ("Referrer-Policy", "no-referrer"), ("Permissions-Policy", "camera=()"), ("Cross-Origin-Opener-Policy", "same-origin"),
]


@contextlib.contextmanager
def site(headers=GOOD, status=200, body=b"", tls=None, seen=None):
    """Loopback web server. headers may be a function of the request handler."""

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            if seen is not None:
                seen.append((self.path, self.headers.get("Origin")))
            self.send_response_only(status)
            for key, value in headers(self) if callable(headers) else headers:
                self.send_header(key, value)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    class Server(http.server.ThreadingHTTPServer):
        def handle_error(self, *args):
            pass  # refused handshakes are expected

    server = Server(("127.0.0.1", 0), Handler)
    if tls:
        server.socket = tls.wrap_socket(server.socket, server_side=True, do_handshake_on_connect=False)
    thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
    thread.start()
    try:
        yield server.server_port
    finally:
        server.shutdown()
        server.server_close()
        thread.join(5)


def tls_context(folder, days=(-1, 365), names=("127.0.0.1",), oldest=None):
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "test")])
    now = dt.datetime.now(dt.timezone.utc)
    sans = []
    for n in names:
        try:
            sans.append(x509.IPAddress(ipaddress.ip_address(n)))
        except ValueError:
            sans.append(x509.DNSName(n))
    cert = (
        x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key()).serial_number(1)
        .not_valid_before(now + dt.timedelta(days=days[0])).not_valid_after(now + dt.timedelta(days=days[1], hours=1))
        .add_extension(x509.SubjectAlternativeName(sans), False)
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), True).sign(key, hashes.SHA256())
    )
    pem = Path(folder) / "cert.pem"
    pem.write_bytes(cert.public_bytes(serialization.Encoding.PEM) + key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    if oldest:
        ctx.set_ciphers("DEFAULT:@SECLEVEL=0")
        ctx.minimum_version = oldest
    ctx.load_cert_chain(pem)
    return ctx, pem


def run(port, https=False, path="/", allow=(), cancel=None):
    return auditor.audit({"host": "127.0.0.1", "port": port, "path": path, "https": https}, allow, cancel)


def found(report):
    return {f["check"]: f["severity"] for f in report["findings"]}


def lower(*pairs):
    return [(k.lower(), v) for k, v in pairs]


class HeaderTests(unittest.TestCase):
    def csp(self, *values):
        return {f["check"]: f["severity"] for f in auditor._check_csp([("content-security-policy", v) for v in values])}

    def test_csp(self):
        cases = {
            "default-src 'self'": {},
            "default-src 'self' 'unsafe-inline'": {"csp-inline": "MEDIUM"},
            "default-src 'self'; script-src 'nonce-x' 'unsafe-inline'": {},
            "default-src 'self'; style-src 'unsafe-inline'": {"csp-inline-style": "LOW"},
            "default-src 'self'; script-src 'self' 'unsafe-eval'": {"csp-eval": "MEDIUM"},
            "default-src *": {"csp-wildcard": "MEDIUM"},
            "default-src 'self'; img-src *": {"csp-wildcard": "LOW"},
            "default-src https://*.example.com": {},
            "script-src 'self'": {"csp-default": "LOW"},
            "DEFAULT-SRC 'SELF'": {},
        }
        for value, expected in cases.items():
            with self.subTest(value):
                self.assertEqual(self.csp(value), expected)
        self.assertEqual(self.csp(), {"csp": "MEDIUM"})
        self.assertEqual(self.csp("default-src *", "default-src 'self'"), {})  # the strict one wins
        only = auditor._check_csp([("content-security-policy-report-only", "default-src 'self'")])
        self.assertIn("blocks nothing", only[0]["evidence"])

    def test_framing(self):
        def bad(*pairs):
            return bool(auditor._check_framing(lower(*pairs)))

        self.assertTrue(bad())
        self.assertFalse(bad(("X-Frame-Options", "sameorigin")))
        self.assertTrue(bad(("X-Frame-Options", "ALLOW-FROM https://a")))
        self.assertFalse(bad(("Content-Security-Policy", "frame-ancestors 'self'")))
        self.assertTrue(bad(("Content-Security-Policy", "frame-ancestors *"), ("X-Frame-Options", "DENY")))

    def test_hsts(self):
        cases = {
            "max-age=31536000; includeSubDomains; preload": {},
            "max-age=31536000; includeSubDomains": {"hsts-preload": "INFO"},
            "max-age=300; includeSubDomains; preload": {"hsts-age": "LOW"},
            "max-age=31536000; preload": {"hsts-subdomains": "LOW"},
            "max-age=0; includeSubDomains": {"hsts": "MEDIUM"}, "nonsense": {"hsts": "MEDIUM"},
        }
        for value, expected in cases.items():
            with self.subTest(value):
                out = auditor._check_hsts([("strict-transport-security", value)], "a.example")
                self.assertEqual({f["check"]: f["severity"] for f in out}, expected)
        self.assertEqual(auditor._check_hsts([], "a.example")[0]["severity"], "MEDIUM")
        self.assertEqual(auditor._check_hsts([], "10.0.0.1")[0]["severity"], "INFO")

    def test_simple_headers(self):
        self.assertEqual(auditor._check_simple_headers(lower(*GOOD)), [])
        self.assertEqual(len(auditor._check_simple_headers([])), 4)
        out = auditor._check_simple_headers(lower(*GOOD[:2], ("Referrer-Policy", "unsafe-url"), *GOOD[3:]))
        self.assertEqual([f["check"] for f in out], ["referrer"])

    def test_cookies_report_names_never_values(self):
        headers = lower(("Set-Cookie", "session=SECRET1; Path=/"),
                        ("Set-Cookie", "theme=SECRET2; Secure; HttpOnly; SameSite=Lax"),
                        ("Set-Cookie", "XSRF-TOKEN=SECRET3; Secure; SameSite=Strict"),
                        ("Set-Cookie", "a=b; Secure; SameSite=Lax"))
        out = auditor._check_cookies(headers, True)
        self.assertEqual({f["check"]: f["evidence"] for f in out}, {
            "cookie-secure": "cookies: session", "cookie-httponly-session": "cookies: session",
            "cookie-httponly": "cookies: a", "cookie-samesite": "cookies: session"})
        self.assertNotIn("SECRET", json.dumps(out))

    def test_leaks_and_directory_listing(self):
        headers = lower(("Server", "Apache/2.4.1"), ("X-Powered-By", "PHP/8.1"), ("X-Debug-Token", "abc"))
        out = auditor._check_leaks(headers, b"<html><title>Index of /backup</title>")
        self.assertEqual({f["check"] for f in out}, {"server-version", "framework", "internal-headers", "directory-listing"})
        self.assertEqual(auditor._check_leaks([("server", "nginx")], b"<title>Index of topics</title>"), [])

    def test_grades(self):
        def score(*severities):
            return auditor.grade([{"severity": s} for s in severities])

        self.assertEqual(score(), (100, "A"))
        self.assertEqual(score("LOW", "LOW", "LOW"), (91, "A"))
        self.assertEqual(score("MEDIUM", "LOW"), (87, "B"))
        self.assertEqual(score("HIGH", "MEDIUM"), (70, "C"))
        self.assertEqual(score("CRITICAL"), (59, "F"))
        self.assertEqual(score(*["HIGH"] * 9), (0, "F"))


class RequestTests(unittest.TestCase):
    def test_clean_site(self):
        seen = []
        with site(seen=seen) as port:
            report = run(port)
        self.assertEqual((report["grade"], report["score"], found(report)), ("A", 100, {"plain-http": "INFO"}))
        self.assertEqual(seen, [("/", None), ("/", auditor.PROBE_ORIGIN)])

    def test_cors(self):
        def echo(credentials):
            return lambda h: [*GOOD, ("Access-Control-Allow-Origin", h.headers.get("Origin") or "https://own.example"),
                              ("Access-Control-Allow-Credentials", credentials)]

        for headers, severity in ((echo("true"), "HIGH"), (echo("false"), "MEDIUM"),
                                  ([*GOOD, ("Access-Control-Allow-Origin", "*")], "LOW")):
            with site(headers) as port:
                self.assertEqual(found(run(port)).get("cors"), severity)

    def test_public_redirect_is_never_contacted(self):
        real = auditor.checks.connect
        contacted = []

        def connect(ip, *a, **k):
            contacted.append(ip)
            return real(ip, *a, **k)

        for status in (301, 302, 303, 307, 308):
            with site([*GOOD, ("Location", "https://8.8.8.8/steal?token=SECRET")], status) as port, \
                    mock.patch("vigilzero.checks.connect", side_effect=connect):
                report = run(port)
            self.assertEqual(found(report)["redirect-stopped"], "INFO")
            self.assertEqual(report["status"], status)
            self.assertNotIn("SECRET", json.dumps(report))
        self.assertEqual(set(contacted), {"127.0.0.1"})

    def test_redirects_are_followed_in_scope_and_limited(self):
        with site() as final, site([("Location", f"http://127.0.0.1:{final}/home?t=SECRET")], 302) as port:
            report = run(port)
        self.assertEqual(report["redirects"], [f"http://127.0.0.1:{final}/home?***"])
        self.assertEqual(report["score"], 100)
        seen = []
        with site([("Location", "/again")], 302, seen=seen) as port:
            report = run(port)
        self.assertIn("more than 5 redirects", str(report["findings"]))
        self.assertEqual(len([s for s in seen if s[1] is None]), 6)

    def test_strange_redirect_targets(self):
        for location in ("ftp://127.0.0.1/", "http://user:PASSWD@127.0.0.1/", "http://[bad", "javascript:alert(1)"):
            with self.subTest(location), site([("Location", location)], 302) as port:
                report = run(port)
                self.assertIn("redirect-stopped", found(report))
                self.assertNotIn("PASSWD", json.dumps(report))

    def test_large_body_is_capped(self):
        with site(body=b"x" * 300_000) as port:
            t = {"host": "127.0.0.1", "port": port, "path": "/", "https": False}
            self.assertEqual(len(auditor._get(t, "127.0.0.1", None)["body"]), auditor.BODY_CAP)

    def test_http_should_redirect_to_https(self):
        t = {"host": "a.example", "port": 443, "path": "/", "https": True}
        for status, location, expected in ((200, None, 1), (301, "https://a.example/", 0), (301, "http://a.example/x", 1)):
            answer = {"status": status, "headers": [("location", location)] if location else []}
            with mock.patch("vigilzero.checks.exchange", return_value=answer):
                self.assertEqual(len(auditor._check_plain_http(t, "10.0.0.1", t, None)), expected)
        with mock.patch("vigilzero.checks.exchange", side_effect=ConnectionRefusedError):
            self.assertEqual(auditor._check_plain_http(t, "10.0.0.1", t, None), [])
        plain = {**t, "https": False, "port": 80}
        self.assertEqual(auditor._check_plain_http(plain, "10.0.0.1", plain, None)[0]["severity"], "MEDIUM")

    def test_cancel_is_quick(self):
        cancel = threading.Event()

        def slow(handler):
            cancel.wait(5)
            time.sleep(0.5)
            return GOOD

        with site(slow) as port:
            threading.Timer(0.2, cancel.set).start()
            start = time.monotonic()
            with self.assertRaises(scope.Cancelled):
                run(port, cancel=cancel)
            self.assertLess(time.monotonic() - start, 1.5)

    def test_url_parsing(self):
        self.assertEqual(auditor.parse_url("nas.local"),
                         {"host": "nas.local", "port": 443, "path": "/", "https": True, "tcp": False})
        t = auditor.parse_url("http://[::1]:8080/a b?q=ü#frag")
        self.assertEqual((t["host"], t["port"], t["path"]), ("::1", 8080, "/a%20b?q=%C3%BC"))
        self.assertEqual(auditor.build_url(t), "http://[::1]:8080/a%20b?q=%C3%BC")
        for bad in ("", "ftp://a/", "https://", "https://a:0/", "https://a:99999/", "https://u:p@a/", "https://a b/",
                    "file:///c:/x"):
            with self.subTest(bad), self.assertRaises(ValueError):
                auditor.parse_url(bad)


class TlsTests(unittest.TestCase):
    def audit(self, **options):
        with tempfile.TemporaryDirectory() as tmp:
            ctx, _ = tls_context(tmp, **options)
            with site(tls=ctx) as port:
                return run(port, https=True)

    def test_certificate_problems(self):
        cases = (
            ({}, {"cert-trust": "HIGH"}),
            ({"days": (-30, -2)}, {"cert-expiry": "CRITICAL"}),
            ({"days": (2, 30)}, {"cert-expiry": "CRITICAL"}),
            ({"days": (-1, 3)}, {"cert-expiry": "CRITICAL", "cert-trust": "HIGH"}),
            ({"days": (-1, 20)}, {"cert-expiry": "MEDIUM", "cert-trust": "HIGH"}),
            ({"names": ("other.example",)}, {"cert-host": "HIGH", "cert-trust": "HIGH"}),
        )
        for options, expected in cases:
            with self.subTest(options):
                report = self.audit(**options)
                self.assertEqual({k: v for k, v in found(report).items() if k.startswith("cert")}, expected)
                self.assertEqual(report["tls"]["version"], "TLSv1.3")
                self.assertEqual(report["tls"]["legacy"], [])

    def test_trusted_certificate(self):
        real = ssl.create_default_context
        with tempfile.TemporaryDirectory() as tmp:
            ctx, pem = tls_context(tmp)
            with site(tls=ctx) as port, mock.patch("ssl.create_default_context", side_effect=lambda: real(cafile=pem)):
                report = run(port, https=True)
        self.assertTrue(report["tls"]["trusted"])
        self.assertEqual(found(report), {"hsts": "INFO"})
        self.assertTrue(auditor.passed(report))

    def test_old_protocols_are_detected(self):
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", DeprecationWarning)
            report = self.audit(oldest=ssl.TLSVersion.TLSv1)
        self.assertEqual(report["tls"]["legacy"], ["TLS 1.0", "TLS 1.1"])
        self.assertEqual(found(report)["tls-legacy"], "MEDIUM")

    def test_host_matching(self):
        match = auditor._host_matches
        self.assertTrue(match("a.example.com", ["*.example.com"]))
        self.assertTrue(match("A.example.com.", ["a.example.com"]))
        for host in ("example.com", "a.b.example.com", "aexample.com"):
            self.assertFalse(match(host, ["*.example.com"]))


class ExportAndStorageTests(unittest.TestCase):
    report = {
        "url": "http://10.0.0.1/", "final_url": "http://10.0.0.1/", "host": "10.0.0.1", "status": 200,
        "at": "2026-12-31T00:00:00+00:00",
        "score": 90, "grade": "A", "redirects": [], "tls": None,
        "findings": [{"severity": "LOW", "check": "server-version", "title": "T", "remediation": "R",
                      "evidence": "=HYPERLINK(\"http://x\") | <img src=x> [a](b)"}],
    }

    def test_formats(self):
        self.assertEqual(json.loads(auditor.export(self.report, "json")), self.report)
        row = list(csv.DictReader(io.StringIO(auditor.export(self.report, "csv"))))[0]
        self.assertTrue(row["evidence"].startswith("'=HYPERLINK"))
        text = auditor.export(self.report, "md")
        self.assertIn("&lt;img src=x&gt;", text)
        self.assertIn(r"\| ", text)
        self.assertIn(r"\[a\]", text)
        with self.assertRaises(ValueError):
            auditor.export(self.report, "exe")

    def test_service_stores_and_blocks_scope(self):
        with data_dir() as data, site() as port:
            report = service.audit_url(data, f"http://127.0.0.1:{port}/?key=SECRET")
            with closing(db.connect(data)) as con:
                rows = db.audit_rows(con)
                self.assertEqual(db.load_audit(con, rows[0]["id"]), report)
                self.assertNotIn("SECRET", rows[0]["url"])
            with mock.patch("vigilzero.checks.connect") as connect, self.assertRaises(ValueError):
                service.audit_url(data, "https://8.8.8.8/")
            connect.assert_not_called()


if __name__ == "__main__":
    unittest.main()
