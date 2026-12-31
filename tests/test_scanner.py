import contextlib
import datetime as dt
import socket
import ssl
import tempfile
import threading
import time
import unittest
from contextlib import closing
from pathlib import Path
from unittest import mock

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from tests.helpers import data_dir
from vigilzero import db, scanner, scope, service

LO = "127.0.0.1"


@contextlib.contextmanager
def talker(reply=b"", tls=None, received=None, read_first=False):
    """Loopback service. Sends reply on connect, or after the first request if read_first."""
    listener = socket.create_server((LO, 0))
    listener.settimeout(0.05)
    stop = threading.Event()

    def serve(conn):
        with contextlib.suppress(OSError):
            conn.settimeout(3)
            if tls:
                conn = tls.wrap_socket(conn, server_side=True)
            if read_first:
                data = conn.recv(2000)
                if received is not None:
                    received.append(data)
            conn.sendall(reply)
            if not read_first and received is not None:
                received.append(conn.recv(2000))
            stop.wait(0 if reply else 3)
        conn.close()

    def accept():
        while not stop.is_set():
            with contextlib.suppress(OSError):
                threading.Thread(target=serve, args=(listener.accept()[0],), daemon=True).start()

    thread = threading.Thread(target=accept, daemon=True)
    thread.start()
    try:
        yield listener.getsockname()[1]
    finally:
        stop.set()
        thread.join(5)
        listener.close()


def tls_context(folder):
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "nas.test")])
    now = dt.datetime.now(dt.timezone.utc)
    sans = x509.SubjectAlternativeName([x509.DNSName("nas.test"), x509.DNSName("files.test")])
    cert = (
        x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key()).serial_number(1)
        .not_valid_before(now).not_valid_after(now + dt.timedelta(days=1)).add_extension(sans, False)
        .sign(key, hashes.SHA256())
    )
    pem = Path(folder) / "cert.pem"
    pem.write_bytes(cert.public_bytes(serialization.Encoding.PEM) + key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(pem)
    return ctx


class PortsAndScopeTests(unittest.TestCase):
    def test_parse_ports(self):
        self.assertEqual(scanner.parse_ports("80, 22,8000-8002,80"), [22, 80, 8000, 8001, 8002])
        for bad in ("", "a", "0", "65536", "90-80", "1-", "-5", "1,,2", "1-99999999"):
            with self.subTest(bad), self.assertRaises(ValueError):
                scanner.parse_ports(bad)

    def test_ranges_must_be_fully_in_scope(self):
        self.assertEqual(scope.expand("192.168.1.0/30"), ["192.168.1.1", "192.168.1.2"])
        self.assertEqual(scope.expand("10.0.0.5"), ["10.0.0.5"])
        self.assertEqual(len(scope.expand("10.0.0.0/22")), 1022)
        self.assertEqual(scope.expand("198.51.100.0/31", ["198.51.100.0/24"]), ["198.51.100.0", "198.51.100.1"])
        for bad in ("8.8.8.0/24", "8.8.8.8", "192.168.0.0/15", "0.0.0.0/0", "10.0.0.0/21", "fc00::/64", "10.0.0.0/99", "", "a b"):
            with self.subTest(bad), self.assertRaises(ValueError):
                scope.expand(bad)

    def test_nothing_is_sent_out_of_scope(self):
        with data_dir() as data, mock.patch("vigilzero.scanner.probe_host") as probe, \
                mock.patch("vigilzero.checks.connect") as connect:
            for call in (lambda: service.discover(data, "8.8.8.0/24"), lambda: service.scan_host(data, "8.8.8.8", [80])):
                with self.assertRaises(ValueError):
                    call()
            probe.assert_not_called()
            connect.assert_not_called()


class DiscoveryTests(unittest.TestCase):
    def test_methods_fall_back(self):
        with mock.patch("vigilzero.scanner.reverse_name", return_value="n"), \
                mock.patch("vigilzero.scanner.ping") as ping, mock.patch("vigilzero.scanner.tcp_alive") as tcp, \
                mock.patch("vigilzero.scanner.arp") as arp:
            for p, t, a, method in ((5, None, None, "ICMP"), (None, 7, None, "TCP"), (None, None, "aa:bb", "ARP")):
                ping.return_value, tcp.return_value, arp.return_value = p, t, a
                self.assertEqual(scanner.probe_host("10.0.0.9")["method"], method)
            arp.return_value = None
            self.assertIsNone(scanner.probe_host("10.0.0.9"))

    def test_refused_connection_counts_as_alive(self):
        with socket.create_server((LO, 0)) as s:
            port = s.getsockname()[1]
        self.assertIsNotNone(scanner.tcp_alive(LO, (port,), timeout=4))

    def test_silent_host_times_out(self):
        fake = mock.Mock(**{"connect_ex.return_value": 10035})
        with mock.patch("vigilzero.scanner.socket.socket", return_value=fake), \
                mock.patch("vigilzero.scanner.select.select", side_effect=lambda *a: (time.sleep(0.02), [], [])):
            self.assertIsNone(scanner.tcp_alive("10.0.0.9", (80,), timeout=0.2))
        fake.close.assert_called_once()

    def test_results_are_sorted_stored_and_counted(self):
        def fake(ip, cancel=None):
            alive = ip != "10.0.0.2"
            return {"host": ip, "hostname": "", "latency_ms": 1, "method": "ICMP", "mac": ""} if alive else None

        seen = []
        with data_dir() as data, mock.patch("vigilzero.scanner.probe_host", side_effect=fake):
            found = service.discover(data, "10.0.0.0/28", progress=lambda *a: seen.append(a[:2]))
            self.assertEqual([h["host"] for h in found][:3], ["10.0.0.1", "10.0.0.3", "10.0.0.4"])
            self.assertEqual(seen[-1], (14, 14))
            service.discover(data, "10.0.0.0/28")
            with closing(db.connect(data)) as con:
                self.assertEqual(len(db.host_rows(con)), 13)

    def test_stop_is_quick(self):
        cancel = threading.Event()

        def slow(ip, cancel=None):
            cancel.wait(10)
            raise scope.Cancelled()

        threading.Timer(0.2, cancel.set).start()
        start = time.monotonic()
        with mock.patch("vigilzero.scanner.probe_host", side_effect=slow), self.assertRaises(scope.Cancelled):
            scanner.discover([f"10.0.0.{i}" for i in range(1, 200)], 16, cancel)
        self.assertLess(time.monotonic() - start, 2)


class BannerTests(unittest.TestCase):
    def test_greeting_is_read_without_sending_anything(self):
        received = []
        with talker(b"SSH-2.0-OpenSSH_9.6\r\n" + b"x" * 5000, received=received) as port:
            banner = scanner.grab_banner(LO, port)
        self.assertTrue(banner.startswith("SSH-2.0-OpenSSH_9.6"))
        self.assertLessEqual(len(banner), scanner.BANNER_CAP)
        time.sleep(0.05)
        self.assertEqual(b"".join(received), b"")

    def test_silent_service(self):
        with talker() as port:
            start = time.monotonic()
            self.assertEqual(scanner.grab_banner(LO, port), "")
            self.assertLess(time.monotonic() - start, 3)

    def test_http_server_and_title(self):
        received = []
        reply = b"HTTP/1.1 200 OK\r\nServer: nginx/1.25\r\n\r\n<html><title>\n Home <b></title>"
        with talker(reply, received=received, read_first=True) as port, mock.patch.object(scanner, "HTTP_PORTS", {port}):
            self.assertEqual(scanner.grab_banner(LO, port), "HTTP 200 | Server: nginx/1.25 | Title: Home")
        self.assertTrue(received[0].startswith(b"GET / HTTP/1.1\r\n"))

    def test_tls_certificate_names(self):
        with tempfile.TemporaryDirectory() as tmp:
            reply = b"HTTP/1.1 401 Unauthorized\r\n\r\n"
            with talker(reply, tls=tls_context(tmp), read_first=True) as port, \
                    mock.patch.object(scanner, "TLS_PORTS", {port}), mock.patch.object(scanner, "HTTPS_PORTS", {port}):
                self.assertEqual(scanner.grab_banner(LO, port), "HTTP 401 | Cert CN=nas.test SAN=nas.test, files.test")

    def test_greeting_formats(self):
        mysql = b"\x4a\x00\x00\x00\x0a8.0.36\x00\x08\x00\x00\x00randomsalt"
        self.assertEqual(scanner._greeting(mysql), "MySQL 8.0.36")
        self.assertEqual(scanner._greeting(bytes(range(128, 200))), "binary greeting")
        self.assertEqual(scanner._greeting(b"220 mail\x1b[31m ready\r\n"), "220 mail [31m ready")


class DriftTests(unittest.TestCase):
    base = scanner.snapshot({22: "open", 80: "open", 443: "closed", 25: "open"},
                            {22: "SSH-2.0-A", 25: "220 mx ESMTP; Thu, 31 Dec 2026 10:00:00 +0200"})

    def test_changes(self):
        now = scanner.snapshot({22: "open", 80: "filtered", 443: "open", 25: "open", 9000: "open"},
                               {22: "SSH-2.0-B", 25: "220 mx ESMTP; Fri, 1 Jan 2027 11:30:12 +0200"})
        self.assertEqual(scanner.drift(self.base, now), {
            "opened": [443], "no_longer_open": {80: "filtered"},
            "banner_changed": {22: {"before": "SSH-2.0-A", "now": "SSH-2.0-B"}},
        })

    def test_missing_banner_is_not_a_change(self):
        now = scanner.snapshot({22: "open"}, {})
        self.assertEqual(scanner.drift(self.base, now), {"opened": [], "no_longer_open": {}})

    def test_only_dates_are_ignored(self):
        for a, b in (("monitor 1", "monitor 2"), ("x-2022", "x-2023"), ("May I help", "May he help")):
            self.assertNotEqual(scanner._stable(a), scanner._stable(b))

    def test_merge_keeps_uncovered_ports(self):
        merged = scanner.merge(self.base, scanner.snapshot({80: "closed", 9000: "open"}, {9000: "new"}))
        self.assertEqual(merged["scanned"], [22, 25, 80, 443, 9000])
        self.assertEqual(merged["open"], [22, 25, 9000])
        self.assertEqual(merged["banners"]["22"], "SSH-2.0-A")
        self.assertEqual(merged["banners"]["9000"], "new")

    def test_scan_baseline_drift_accept(self):
        with data_dir() as data, talker(b"SSH-2.0-A\r\n") as port, socket.create_server((LO, 0)) as other:
            extra = other.getsockname()[1]
            events = []
            snap, changes = service.scan_host(data, LO, [port], progress=lambda *a: events.append(a))
            self.assertIsNone(changes)
            self.assertEqual(events, [("state", port, "open"), ("banner", port, "SSH-2.0-A")])
            service.save_baseline(data, LO, {**snap, "scanned": sorted([port, extra])})
            snap, changes = service.scan_host(data, LO, [extra])
            self.assertEqual(changes["opened"], [extra])
            self.assertEqual(service.last_scan(data, LO)[1]["opened"], [extra])
            service.save_baseline(data, LO, snap, accept=True)
            _, changes, base = service.last_scan(data, LO)
            self.assertFalse(any(changes.values()))
            self.assertEqual(base["open"], sorted([port, extra]))
            with closing(db.connect(data)) as con:
                self.assertEqual(con.execute("SELECT COUNT(*) FROM baselines").fetchone()[0], 2)

    def test_port_states_in_rows(self):
        rows = scanner.port_rows(scanner.snapshot({80: "open", 81: "closed", 82: "filtered"}, {80: "HTTP 200"}))
        self.assertEqual([(r["port"], r["state"], r["service"]) for r in rows],
                         [(80, "open", "http"), (81, "closed", ""), (82, "filtered", "")])


if __name__ == "__main__":
    unittest.main()
