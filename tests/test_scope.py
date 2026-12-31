import socket
import threading
import time
import unittest
from unittest import mock

from tests.helpers import data_dir
from vigilzero import scope


def answers(*ips):
    return [(socket.AF_INET6 if ":" in ip else socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, 0)) for ip in ips]


class ScopeTests(unittest.TestCase):
    def test_private_allowed_public_blocked(self):
        for ip in ("127.0.0.1", "10.1.2.3", "172.31.0.1", "192.168.0.9", "::1", "fd00::1"):
            with self.subTest(ip), mock.patch("socket.getaddrinfo", return_value=answers(ip)):
                self.assertEqual(scope.resolve(ip), ip)
        for ip in ("8.8.8.8", "172.32.0.1", "169.254.169.254", "::ffff:8.8.8.8", "2001:4860:4860::8888"):
            with self.subTest(ip), mock.patch("socket.getaddrinfo", return_value=answers(ip)):
                with self.assertRaises(ValueError):
                    scope.resolve(ip)

    def test_one_public_address_blocks_the_name(self):
        with mock.patch("socket.getaddrinfo", return_value=answers("10.0.0.5", "8.8.8.8")):
            with self.assertRaises(ValueError):
                scope.resolve("mixed.example")

    def test_bad_lines_are_reported_and_never_widen_scope(self):
        with data_dir() as data:
            (data / "allow.txt").write_text("198.51.100.0/24 # ok\n10.0.0.0/99\n\nbad..host good.example\n", "utf-8")
            entries, problems = scope.load_allow(data)
        self.assertEqual(entries, ["198.51.100.0/24", "good.example"])
        self.assertEqual([n for n, _ in problems], [2, 4])
        with mock.patch("socket.getaddrinfo", return_value=answers("8.8.8.8")):
            with self.assertRaises(ValueError):
                scope.resolve("8.8.8.8", entries)

    def test_slow_dns_times_out_and_can_be_cancelled(self):
        release = threading.Event()
        try:
            with mock.patch("socket.getaddrinfo", side_effect=lambda *a, **k: release.wait(20)):
                start = time.monotonic()
                with self.assertRaises(TimeoutError):
                    scope.resolve("slow.example", timeout=0.3)
                cancel = threading.Event()
                cancel.set()
                with self.assertRaises(scope.Cancelled):
                    scope.resolve("slow.example", cancel=cancel)
                self.assertLess(time.monotonic() - start, 2)
        finally:
            release.set()


if __name__ == "__main__":
    unittest.main()
