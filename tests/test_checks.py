import contextlib
import socket
import threading
import time
import unittest

from tests.helpers import http_server
from vigilzero import checks


@contextlib.contextmanager
def drip_server():
    """Accept connections and send a header byte every 0.1s, never finishing."""
    stop = threading.Event()
    listener = socket.create_server(("127.0.0.1", 0))
    listener.settimeout(0.1)

    def work():
        conns = []
        while not stop.is_set():
            with contextlib.suppress(OSError):
                conns.append(listener.accept()[0])
            for c in conns:
                with contextlib.suppress(OSError):
                    c.sendall(b"H")
        for c in conns:
            c.close()

    thread = threading.Thread(target=work, daemon=True)
    thread.start()
    try:
        yield listener.getsockname()[1]
    finally:
        stop.set()
        thread.join(5)
        listener.close()


def target(port, https=0, tcp=0):
    return {"host": "127.0.0.1", "port": port, "path": "/", "https": https, "tcp": tcp}


class DeadlineTests(unittest.TestCase):
    def test_slow_drip_hits_the_overall_deadline(self):
        with drip_server() as port:
            for https in (0, 1):
                with self.subTest(https=https):
                    start = time.monotonic()
                    with self.assertRaises(OSError):
                        checks.fetch(target(port, https), "127.0.0.1", timeout=0.6)
                    self.assertLess(time.monotonic() - start, 1.6)

    def test_cancel_interrupts_fetch_and_retry_wait(self):
        with drip_server() as port:
            cancel = threading.Event()
            threading.Timer(0.3, cancel.set).start()
            start = time.monotonic()
            with self.assertRaises(checks.Cancelled):
                checks.uptime(target(port), "127.0.0.1", cancel=cancel)
            self.assertLess(time.monotonic() - start, 1.5)

    def test_cancel_stops_a_scan_quickly(self):
        cancel = threading.Event()
        threading.Timer(0.3, cancel.set).start()
        start = time.monotonic()
        with self.assertRaises(checks.Cancelled):
            checks.scan("127.0.0.1", range(1, 5000), workers=8, cancel=cancel)
        self.assertLess(time.monotonic() - start, 2)

    def test_port_states(self):
        with socket.create_server(("127.0.0.1", 0)) as listener:
            port = listener.getsockname()[1]
            self.assertEqual(checks.port_state("127.0.0.1", port), "open")
        self.assertEqual(checks.port_state("127.0.0.1", port), "closed")

    def test_uptime_reports_latency(self):
        with http_server(204) as port:
            out = checks.uptime(target(port), "127.0.0.1")
        self.assertTrue(out["up"])
        self.assertIsInstance(out["latency_ms"], int)


class WebhookTests(unittest.TestCase):
    def test_url_rules(self):
        for good in ("https://example.com/x", "http://127.0.0.1:9/x", "http://localhost/x", "http://[::1]:9/x"):
            self.assertEqual(checks.validate_webhook_url(f" {good} "), good)
        for bad in ("http://example.com/x", "http://192.168.1.5/x", "ftp://a/b", "https://", "https://a b/c", "",
                    "https://user:pw@example.com/x", "http://127.0.0.1.evil.example/x", "https://a:99999/x"):
            with self.subTest(bad), self.assertRaises(ValueError):
                checks.validate_webhook_url(bad)

    def test_masking_hides_every_secret(self):
        cases = {
            "https://discord.com/api/webhooks/123/TOKEN": "https://discord.com/api/webhooks/***/***",
            "https://hooks.slack.com/services/T0/B0/TOKEN": "https://hooks.slack.com/services/***/***/***",
            "https://example.com/TOKEN": "https://example.com/***",
            "https://example.com/a?key=TOKEN": "https://example.com/***?***",
            "https://user:TOKEN@example.com/": "https://example.com",
        }
        for url, masked in cases.items():
            self.assertEqual(checks.mask_webhook_url(url), masked)

    def test_redirect_is_not_followed(self):
        reached = []
        with http_server(204, received=reached) as final:
            for status in (301, 302, 303, 307, 308):
                with http_server(status, {"Location": f"http://127.0.0.1:{final}/x"}) as port:
                    sent, text = checks.send_webhook(f"http://127.0.0.1:{port}/h", "TEST", "h", "check", True, "d")
                self.assertEqual((sent, text), (False, f"HTTP {status}"))
        self.assertEqual(reached, [])


if __name__ == "__main__":
    unittest.main()
