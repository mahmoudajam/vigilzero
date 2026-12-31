import contextlib
import io
import json
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

from tests.helpers import data_dir, http_server
from vigilzero import cli, web


class CliTests(unittest.TestCase):
    def call(self, data, *args):
        out = io.StringIO()
        with redirect_stdout(out), redirect_stderr(out):
            code = cli.main(["--data-dir", str(data), *args])
        return code, out.getvalue()

    def test_target_lifecycle(self):
        with data_dir() as data, mock.patch("vigilzero.checks.uptime", return_value={"up": True, "detail": "x"}):
            self.assertEqual(self.call(data, "add", "127.0.0.1", "--tcp", "--port", "80")[0], 0)
            self.assertEqual(self.call(data, "check")[0], 0)
            code, out = self.call(data, "add", "127.0.0.1", "--tcp", "--port", "81")
            self.assertEqual(code, 0)
            self.assertIn("history kept", out)
            self.assertIn("(1/1 checks up)", self.call(data, "history")[1])
            self.assertEqual(self.call(data, "edit", "127.0.0.1", "--type", "http", "--interval", "30")[0], 0)
            self.assertEqual(self.call(data, "disable", "127.0.0.1")[0], 0)
            code, out = self.call(data, "check")
            self.assertEqual(code, 1)
            self.assertIn("disabled", out)
            self.assertEqual(self.call(data, "check", "127.0.0.1")[0], 0)
            self.assertEqual(self.call(data, "enable", "127.0.0.1")[0], 0)
            self.assertEqual(self.call(data, "check")[0], 0)
            self.assertEqual(self.call(data, "remove", "127.0.0.1")[0], 0)
            self.assertIn("no history yet", self.call(data, "history")[1])

    def test_discover_and_ports(self):
        found = {"host": "10.0.0.1", "hostname": "nas", "latency_ms": 2, "method": "ICMP", "mac": ""}
        with data_dir() as data, mock.patch("vigilzero.scanner.probe_host", return_value=found), \
                mock.patch("vigilzero.checks.scan", return_value={80: "open", 81: "closed"}), \
                mock.patch("vigilzero.scanner.grab_banner", return_value="HTTP 200"):
            code, out = self.call(data, "discover", "10.0.0.1")
            self.assertEqual(code, 0)
            self.assertIn("1 host found", out)
            code, out = self.call(data, "ports", "10.0.0.1", "--ports", "80,81")
            self.assertEqual(code, 0)
            self.assertIn("HTTP 200", out)
            self.assertIn("1 open of 2 scanned", out)
            self.assertEqual(self.call(data, "discover", "8.8.8.0/24")[0], 1)
            self.assertEqual(self.call(data, "ports", "10.0.0.0/24")[0], 1)

    def test_audit(self):
        with data_dir() as data, http_server(200) as port:
            url = f"http://127.0.0.1:{port}/"
            code, out = self.call(data, "audit", url)
            self.assertEqual(code, 1)
            self.assertIn("No Content-Security-Policy", out)
            self.assertEqual(json.loads(self.call(data, "audit", url, "--format", "json")[1])["url"], url)
            target = data / "r.csv"
            self.assertIn("saved to", self.call(data, "audit", url, "--format", "csv", "--output", str(target))[1])
            self.assertIn("severity", target.read_text("utf-8"))
            self.call(data, "add", "127.0.0.1", "--tcp", "--port", str(port))
            for args in (("audit",), ("audit", "127.0.0.1")):
                code, out = self.call(data, *args)
                self.assertEqual(code, 1)
                self.assertIn("skipped, a TCP-only target", out)
            self.call(data, "edit", "127.0.0.1", "--type", "http")
            self.assertIn('"grade": ', self.call(data, "audit")[1])
            for args in (("--format", "md"), (url, "--output", "x"), ("https://8.8.8.8/",)):
                self.assertEqual(self.call(data, "audit", *args)[0], 1)

    def test_foreign_text_fits_any_output_encoding(self):
        title = "\u65e5\u672c \U0001f600"
        report = {"grade": "A", "score": 100, "final_url": "http://10.0.0.1/", "tls": None, "findings": [
            {"severity": "LOW", "check": "c", "title": title, "evidence": title, "remediation": "r"}]}
        with data_dir() as data, mock.patch("vigilzero.service.audit_url", return_value=report):
            for args in ((), ("--format", "json")):
                raw = io.BytesIO()
                with contextlib.redirect_stdout(io.TextIOWrapper(raw, encoding="cp1252", write_through=True)) as out:
                    self.assertEqual(cli.main(["audit", "http://10.0.0.1/", *args, "--data-dir", str(data)]), 0)
                    out.flush()
                    text = raw.getvalue().decode("cp1252")
                self.assertIn("\\u65e5", text)
            self.assertEqual(json.loads(text)["findings"][0]["title"], title)

    def test_serve_does_not_share_its_port(self):
        with web.Server(("127.0.0.1", 0), None) as first:
            with data_dir() as data:
                self.assertEqual(self.call(data, "serve", "--port", str(first.server_port))[0], 1)

    def test_errors_are_short_and_exit_1(self):
        with data_dir() as data:
            for args in (("add", "bad host"), ("add", "h", "--port", "99999"), ("edit", "missing"),
                         ("enable", "missing"), ("check",), ("webhook", "--test"), ("webhook", "http://example.com/x")):
                with self.subTest(args):
                    code, out = self.call(data, *args)
                    self.assertEqual(code, 1)
                    self.assertNotIn("Traceback", out)

    def test_gui_is_chosen_only_without_a_subcommand(self):
        self.assertIsNotNone(cli.gui_data_dir([]))
        self.assertEqual(cli.gui_data_dir(["--data-dir", "a b"]), Path("a b"))
        self.assertEqual(cli.gui_data_dir(["--data-dir=a b"]), Path("a b"))
        for args in (["check"], ["--help"], ["--data-dir", "x", "check"], ["--data-dir"]):
            self.assertIsNone(cli.gui_data_dir(args))


if __name__ == "__main__":
    unittest.main()
