import sqlite3
import threading
import unittest
from contextlib import closing

from tests.helpers import data_dir
from vigilzero import db

# The exact schema written by vigilzero before schema_version existed.
V0 = """CREATE TABLE targets(host TEXT PRIMARY KEY, port INT, path TEXT, https INT, tcp INT, baseline TEXT);
CREATE TABLE results(host TEXT, kind TEXT, at TEXT, data TEXT, PRIMARY KEY(host, kind));
CREATE TABLE history(id INTEGER PRIMARY KEY AUTOINCREMENT, host TEXT NOT NULL, kind TEXT NOT NULL, at TEXT NOT NULL,
 ok INT NOT NULL, data TEXT NOT NULL);
CREATE INDEX idx_history_host_kind ON history(host, kind, id DESC);
CREATE TABLE settings(key TEXT PRIMARY KEY, value TEXT NOT NULL);
INSERT INTO targets VALUES('10.0.0.5',443,'/',1,0,'{"scanned":[80],"open":[]}');
INSERT INTO results VALUES('10.0.0.5','check','2026-01-01T00:00:00+00:00','OK {}');
INSERT INTO history(host,kind,at,ok,data) VALUES
 ('10.0.0.5','check','2026-01-01T00:00:00+00:00',1,'OK {"up": true}'),
 ('10.0.0.5','check','2026-01-01T00:01:00+00:00',0,'FAIL {"up": false}'),
 ('10.0.0.5','check','2026-01-01T00:02:00+00:00',0,'FAIL {"error": "outside the allowed scope"}'),
 ('10.0.0.5','scan','2026-01-01T00:03:00+00:00',0,'FAIL {"opened": [80]}');
INSERT INTO settings VALUES('webhook_url','https://example.com/hook');"""


class DatabaseTests(unittest.TestCase):
    def test_v0_is_backed_up_and_migrated_without_loss(self):
        with data_dir() as data:
            with closing(sqlite3.connect(data / db.DB_NAME)) as old:
                old.executescript(V0)
            for _ in range(2):  # the second open must change nothing
                with closing(db.connect(data)) as con:
                    self.assertEqual([r["state"] for r in con.execute("SELECT state FROM history ORDER BY id")],
                                     ["UP", "DOWN", "ERROR", "FAIL"])
                    target = db.get_targets(con)[0]
                    self.assertEqual((target["enabled"], target["baseline"]), (1, '{"scanned":[80],"open":[]}'))
                    self.assertEqual(target["has_baseline"], 1)
                    self.assertEqual(db.get_baseline(con, "10.0.0.5")["scanned"], [80])
                    self.assertEqual(con.execute("SELECT COUNT(*) FROM baselines").fetchone()[0], 1)
                    self.assertEqual(db.get_setting(con, "webhook_url"), "https://example.com/hook")
                    self.assertEqual(len(db.latest_results(con)), 1)
                    self.assertEqual([r["version"] for r in con.execute("SELECT version FROM schema_version")],
                                     list(range(1, db.SCHEMA_VERSION + 1)))
                    self.assertEqual(tuple(db.uptime_rows(con)[0]), ("10.0.0.5", 2, 1))
            with closing(sqlite3.connect(data / "vigilzero.db.bak-v0")) as copy:
                self.assertEqual(copy.execute("SELECT COUNT(*) FROM history").fetchone()[0], 4)
                self.assertNotIn("state", [c[1] for c in copy.execute("PRAGMA table_info(history)")])

    def test_new_database_needs_no_backup(self):
        with data_dir() as data:
            db.connect(data).close()
            self.assertEqual([p.name for p in data.iterdir()], [db.DB_NAME])

    def test_simultaneous_first_opens(self):
        for old in (False, True):
            for _ in range(8):
                with self.subTest(old=old), data_dir() as data:
                    if old:
                        with closing(sqlite3.connect(data / db.DB_NAME)) as con:
                            con.executescript(V0)
                    gate, errors = threading.Barrier(8), []

                    def work(data=data, gate=gate, errors=errors):
                        gate.wait()
                        try:
                            db.connect(data).close()
                        except Exception as e:
                            errors.append(repr(e))

                    threads = [threading.Thread(target=work) for _ in range(8)]
                    for t in threads:
                        t.start()
                    for t in threads:
                        t.join()
                    self.assertEqual(errors, [])
                    self.assertEqual((data / "vigilzero.db.bak-v0").exists(), old)
                    self.assertEqual(list(data.glob("*.tmp")), [])

    def test_failed_migration_rolls_back(self):
        def broken(con):
            con.execute("ALTER TABLE targets ADD COLUMN half_done INT")
            raise sqlite3.OperationalError("boom")

        with data_dir() as data:
            with closing(sqlite3.connect(data / db.DB_NAME)) as old:
                old.executescript(V0)
            original, db.MIGRATIONS = db.MIGRATIONS, (broken,)
            try:
                with self.assertRaises(sqlite3.OperationalError):
                    db.connect(data)
            finally:
                db.MIGRATIONS = original
            with closing(sqlite3.connect(data / db.DB_NAME)) as con:
                self.assertNotIn("half_done", [c[1] for c in con.execute("PRAGMA table_info(targets)")])
            db.connect(data).close()

    def test_newer_database_is_refused(self):
        with data_dir() as data:
            with closing(db.connect(data)) as con, con:
                con.execute("INSERT INTO schema_version VALUES(999,'x')")
            with self.assertRaises(RuntimeError):
                db.connect(data)

    def test_overview_windows_streak_and_remove(self):
        with data_dir() as data, closing(db.connect(data)) as con:
            db.save_target(con, "h", 80, "/", False, False)
            for state, ok in (("UP", 1), ("DOWN", 0), ("ERROR", 0), ("DOWN", 0)):
                db.record(con, "h", "check", state, ok, "x", 5)
            with con:
                con.execute("INSERT INTO history(host,kind,at,ok,data,state) VALUES('h','check',?,1,'x','OLD')",
                            (db._ago(days=3),))
            row = db.overview(con)[0]
            self.assertEqual(row["streak"], 2)
            self.assertAlmostEqual(row["up_24h"], 100 / 3)
            self.assertAlmostEqual(row["up_7d"], 50)
            db.add_alert(con, "h", "check", "ALERT", True, "x")
            self.assertTrue(db.remove_target(con, "h"))
            db.save_scan(con, "h", {"scanned": []})
            db.save_baseline(con, "h", {"scanned": []})
            report = {"host": "h", "url": "u", "at": db._ago(days=9), "grade": "A", "score": 97, "tls": None, "findings": [
                {"severity": "LOW", "check": "c", "title": "t", "evidence": "e", "remediation": "r"}]}
            for _ in range(2):
                number = db.save_audit(con, report)
            self.assertEqual(db.load_audit(con, number), report)
            db.purge_history(con, 7)
            self.assertEqual(con.execute("SELECT COUNT(*) FROM findings").fetchone()[0], 1)
            db.remove_target(con, "h")
            for table in ("audits", "findings", "scans", "baselines", "targets", "results", "history", "alerts"):
                self.assertEqual(con.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0], 0, table)
            self.assertEqual(db.record(con, "h", "check", "UP", 1, "x"), "gone")

    def test_purge_keeps_last_real_result(self):
        with data_dir() as data, closing(db.connect(data)) as con:
            db.save_target(con, "h", 80, "/", False, False)
            with con:
                for ok in (1, 0):
                    con.execute("INSERT INTO history(host,kind,at,ok,data,state) VALUES('h','check',?,?,'x','UP')",
                                (db._ago(days=30), ok))
            self.assertEqual(db.purge_history(con, 0), 0)
            self.assertEqual(db.purge_history(con, 7), 1)
            self.assertEqual([r["ok"] for r in con.execute("SELECT ok FROM history")], [0])


if __name__ == "__main__":
    unittest.main()
