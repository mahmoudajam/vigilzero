import json
import socket
import threading
import time
import unittest
from contextlib import closing
from unittest import mock

from tests.helpers import data_dir, http_server
from vigilzero import db, scope, service

UP = {"up": True, "detail": "tcp open", "latency_ms": 3}
DOWN = {"up": False, "detail": "tcp not open"}


def add(data, host="127.0.0.1", **kw):
    with closing(db.connect(data)) as con:
        db.save_target(con, host, kw.get("port", 80), "/", False, True, kw.get("interval_s"))
        return db.get_targets(con, host)[0]


def alerts(data):
    with closing(db.connect(data)) as con:
        return [(r["event"], r["delivered"]) for r in reversed(db.alert_rows(con))]


class RunTests(unittest.TestCase):
    def run_states(self, data, t, outcomes):
        states = []
        for outcome in outcomes:
            if isinstance(outcome, Exception):
                patch = mock.patch("vigilzero.scope.resolve", side_effect=outcome)
            else:
                patch = mock.patch("vigilzero.checks.uptime", return_value=outcome)
            with patch:
                states.append(service.run_one(data, t, "check")["state"])
        return states

    def test_alert_once_recover_once_and_ignore_errors(self):
        hits = []
        with data_dir() as data, http_server(204, received=hits) as port:
            t = add(data)
            with closing(db.connect(data)) as con:
                db.set_setting(con, "webhook_url", f"http://127.0.0.1:{port}/SECRET")
            blocked = ValueError("outside the allowed scope")
            states = self.run_states(data, t, [UP, DOWN, blocked, DOWN, UP, blocked, UP])
            self.assertEqual(states, ["UP", "DOWN", "ERROR", "DOWN", "UP", "ERROR", "UP"])
            self.assertEqual([h["event"] for h in hits], ["ALERT", "RECOVERY"])
            self.assertEqual(alerts(data), [("ALERT", 1), ("RECOVERY", 1)])
            with closing(db.connect(data)) as con:
                self.assertEqual(tuple(db.uptime_rows(con)[0]), ("127.0.0.1", 5, 3))
            self.assertNotIn("SECRET", json.dumps(hits))

    def test_dns_failure_is_an_outage_only_after_success(self):
        gone = socket.gaierror(11001, "getaddrinfo failed")
        with data_dir() as data:
            self.assertEqual(self.run_states(data, add(data), [gone, UP, gone]), ["ERROR", "UP", "DOWN"])

    def test_bad_allow_line_only_warns(self):
        with data_dir() as data:
            t = add(data)
            (data / "allow.txt").write_text("10.0.0.0/99", "utf-8")
            with mock.patch("vigilzero.checks.uptime", return_value=UP):
                result = service.run_one(data, t, "check")
            self.assertEqual(result["state"], "UP")
            self.assertIn("line 1", result["warnings"][0])

    def test_unsafe_saved_webhook_is_kept_but_not_used(self):
        with data_dir() as data:
            t = add(data)
            with closing(db.connect(data)) as con:
                db.set_setting(con, "webhook_url", "http://example.com/TOKEN")
            with mock.patch("vigilzero.checks.send_webhook") as send, \
                    mock.patch("vigilzero.checks.uptime", return_value=DOWN):
                result = service.run_one(data, t, "check")
            send.assert_not_called()
            self.assertIn("https://", result["warnings"][0])
            self.assertNotIn("TOKEN", str(result))
            self.assertEqual(alerts(data), [("ALERT", 0)])

    def test_cancelled_check_stores_nothing(self):
        with data_dir() as data:
            t, cancel = add(data), threading.Event()
            cancel.set()
            with self.assertRaises(scope.Cancelled):
                service.run_one(data, t, "check", cancel=cancel)
            with closing(db.connect(data)) as con:
                self.assertEqual(db.history_rows(con), [])

    def test_target_validation(self):
        service.validate_target("host_1.example", 443, "/a?b=1", 60)
        for args in (("", 80), ("bad host", 80), ("-x", 80), ("h", 0), ("h", 70000), ("h", 80, "x"), ("h", 80, "/a b"),
                     ("h", 80, "/\r\nX: y"), ("h", 80, "/", 1)):
            with self.subTest(args), self.assertRaises(ValueError):
                service.validate_target(*args)


class MonitorTests(unittest.TestCase):
    def test_interval_disabled_targets_and_stop(self):
        seen, entered = [], threading.Event()

        def slow(t, ip, cancel=None):
            seen.append(t["host"])
            entered.set()
            cancel.wait(10)
            raise scope.Cancelled()

        with data_dir() as data:
            add(data)
            add(data, "127.0.0.2")
            with closing(db.connect(data)) as con:
                db.set_enabled(con, "127.0.0.2", False)
            monitor = service.Monitor(data)
            with mock.patch("vigilzero.checks.uptime", side_effect=slow):
                monitor.start()
                self.assertTrue(entered.wait(5))
                self.assertEqual(monitor.active, 1)
                start = time.monotonic()
                self.assertTrue(monitor.stop())
                self.assertLess(time.monotonic() - start, 2)
            self.assertEqual(seen, ["127.0.0.1"])
            self.assertEqual(monitor.active, 0)
            self.assertFalse([t for t in threading.enumerate() if t.name.startswith(("vigilzero-monitor", "vigilzero-check"))])

    def test_each_target_uses_its_own_interval(self):
        submitted = []
        monitor = service.Monitor("unused")
        pool = mock.Mock(submit=lambda fn, t, kind, key, cancel: (submitted.append(t["host"]), monitor._busy.discard(key)))
        fast = {"host": "fast", "has_baseline": 0, "tcp": 1, "interval_s": 5}
        slow = {"host": "slow", "has_baseline": 0, "tcp": 1, "interval_s": None}
        for clock in (100, 104, 106):
            with mock.patch("vigilzero.service.time.monotonic", return_value=clock):
                monitor._submit(pool, [fast, slow], 60, None)
        self.assertEqual(submitted, ["fast", "slow", "fast"])


if __name__ == "__main__":
    unittest.main()
