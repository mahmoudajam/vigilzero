"""SQLite storage. Every SQL statement in vigilzero lives here."""
import json
import os
import sqlite3
from contextlib import closing
from datetime import datetime, timedelta, timezone
from pathlib import Path

DB_NAME = "vigilzero.db"

_V0 = (
    "CREATE TABLE IF NOT EXISTS targets(host TEXT PRIMARY KEY, port INT, path TEXT, https INT, tcp INT, baseline TEXT)",
    "CREATE TABLE IF NOT EXISTS results(host TEXT, kind TEXT, at TEXT, data TEXT, PRIMARY KEY(host, kind))",
    "CREATE TABLE IF NOT EXISTS history(id INTEGER PRIMARY KEY AUTOINCREMENT, host TEXT NOT NULL, kind TEXT NOT NULL, "
    "at TEXT NOT NULL, ok INT NOT NULL, data TEXT NOT NULL)",
    "CREATE INDEX IF NOT EXISTS idx_history_host_kind ON history(host, kind, id DESC)",
    "CREATE TABLE IF NOT EXISTS settings(key TEXT PRIMARY KEY, value TEXT NOT NULL)",
)


def default_data_dir() -> Path:
    local = os.environ.get("LOCALAPPDATA") or Path.home() / ".local" / "share"
    return Path(local) / "vigilzero"


def now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _ago(**delta) -> str:
    return (datetime.now(timezone.utc) - timedelta(**delta)).isoformat(timespec="seconds")


def _add_column(con, table, name, decl):
    if name not in {r["name"] for r in con.execute(f"PRAGMA table_info({table})")}:
        con.execute(f"ALTER TABLE {table} ADD COLUMN {name} {decl}")


def _to_v1(con):
    _add_column(con, "targets", "enabled", "INT NOT NULL DEFAULT 1")
    _add_column(con, "targets", "interval_s", "INT")
    _add_column(con, "targets", "created_at", "TEXT")
    _add_column(con, "history", "latency_ms", "INT")
    _add_column(con, "history", "state", "TEXT")
    # Before v1 an uptime check stored {"error": ...} only when the target could not be tested at all.
    con.execute(
        """UPDATE history SET state = CASE
             WHEN kind='check' AND ok=0 AND data LIKE 'FAIL {"error"%' THEN 'ERROR'
             WHEN kind='check' THEN CASE WHEN ok THEN 'UP' ELSE 'DOWN' END
             WHEN ok THEN 'OK' ELSE 'FAIL' END
           WHERE state IS NULL"""
    )
    con.execute(
        "CREATE TABLE IF NOT EXISTS alerts(id INTEGER PRIMARY KEY AUTOINCREMENT, at TEXT NOT NULL, host TEXT NOT NULL, "
        "kind TEXT NOT NULL, event TEXT NOT NULL, delivered INT NOT NULL, detail TEXT NOT NULL)"
    )
    con.execute("CREATE INDEX IF NOT EXISTS idx_history_at ON history(kind, host, at)")


def _to_v2(con):
    con.execute(
        "CREATE TABLE IF NOT EXISTS hosts(host TEXT PRIMARY KEY, hostname TEXT NOT NULL, latency_ms INT, "
        "method TEXT NOT NULL, mac TEXT NOT NULL, first_seen TEXT NOT NULL, last_seen TEXT NOT NULL)"
    )
    for table in ("scans", "baselines"):
        con.execute(
            f"CREATE TABLE IF NOT EXISTS {table}(id INTEGER PRIMARY KEY AUTOINCREMENT, host TEXT NOT NULL, "
            "at TEXT NOT NULL, data TEXT NOT NULL)"
        )
        con.execute(f"CREATE INDEX IF NOT EXISTS idx_{table}_host ON {table}(host, id DESC)")
    # targets.baseline stays as it was; from now on the baselines table is used instead.
    con.execute(
        """INSERT INTO baselines(host, at, data) SELECT host, ?, baseline FROM targets
           WHERE baseline IS NOT NULL AND host NOT IN (SELECT host FROM baselines)""",
        (now(),),
    )


def _to_v3(con):
    con.execute(
        "CREATE TABLE IF NOT EXISTS audits(id INTEGER PRIMARY KEY AUTOINCREMENT, host TEXT NOT NULL, url TEXT NOT NULL, "
        "at TEXT NOT NULL, grade TEXT NOT NULL, score INT NOT NULL, data TEXT NOT NULL)"
    )
    con.execute(
        "CREATE TABLE IF NOT EXISTS findings(id INTEGER PRIMARY KEY AUTOINCREMENT, audit_id INT NOT NULL, "
        "severity TEXT NOT NULL, check_id TEXT NOT NULL, title TEXT NOT NULL, evidence TEXT NOT NULL, remediation TEXT NOT NULL)"
    )
    con.execute("CREATE INDEX IF NOT EXISTS idx_findings_audit ON findings(audit_id)")


MIGRATIONS = (_to_v1, _to_v2, _to_v3)
SCHEMA_VERSION = len(MIGRATIONS)


def _tables(con):
    return {r["name"] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'")}


def _version(con):
    if "schema_version" not in _tables(con):
        return None
    row = con.execute("SELECT MAX(version) AS v FROM schema_version").fetchone()
    return row["v"] or 0


def _backup(data, version):
    """Copy the database. The caller holds the write lock, so nothing changes meanwhile."""
    target = data / f"{DB_NAME}.bak-v{version}"
    if target.exists():
        return
    partial = target.with_name(target.name + ".tmp")
    partial.unlink(missing_ok=True)
    with closing(sqlite3.connect(data / DB_NAME, timeout=10)) as source, closing(sqlite3.connect(partial)) as copy:
        source.backup(copy)
    partial.replace(target)


def _migrate(con, data):
    if _version(con) == SCHEMA_VERSION:
        return
    # Lock first: the window and the CLI may both open an old database at the same moment.
    con.execute("BEGIN IMMEDIATE")
    try:
        version = _version(con)
        if version is not None and version > SCHEMA_VERSION:
            raise RuntimeError(
                f"{DB_NAME} was written by a newer vigilzero (schema {version}, this build knows {SCHEMA_VERSION})")
        version = version or 0
        if version < SCHEMA_VERSION:
            if "targets" in _tables(con):
                _backup(data, version)
            for statement in _V0:
                con.execute(statement)
            con.execute("CREATE TABLE IF NOT EXISTS schema_version(version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL)")
            for number in range(version, SCHEMA_VERSION):
                MIGRATIONS[number](con)
                con.execute("INSERT INTO schema_version VALUES(?,?)", (number + 1, now()))
        con.commit()
    except BaseException:
        con.rollback()
        raise


def _use_wal(con):
    """WAL lets the window and CLI read while the other writes. The setting is stored in the file."""
    try:
        if con.execute("PRAGMA journal_mode").fetchone()[0] != "wal":
            con.execute("PRAGMA journal_mode=WAL")
    except sqlite3.OperationalError:
        pass  # another connection is busy; the next one to open the file switches it


def connect(data):
    """Open the database, upgrading it first if needed. The caller closes it."""
    data = Path(data)
    data.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(data / DB_NAME, timeout=10)
    try:
        con.row_factory = sqlite3.Row
        _migrate(con, data)
        _use_wal(con)
    except BaseException:
        con.close()
        raise
    return con


# --- settings ---------------------------------------------------------------

def get_setting(con, key, default=""):
    row = con.execute("SELECT value FROM settings WHERE key=?", (key,)).fetchone()
    return row["value"] if row else default


def get_int(con, key, default):
    try:
        return int(get_setting(con, key, default))
    except ValueError:
        return default


def set_setting(con, key, value):
    with con:
        if value is None:
            con.execute("DELETE FROM settings WHERE key=?", (key,))
        else:
            con.execute("REPLACE INTO settings VALUES(?,?)", (key, str(value)))


# --- targets ----------------------------------------------------------------

def get_targets(con, host=None):
    return con.execute(
        """SELECT *, EXISTS(SELECT 1 FROM baselines b WHERE b.host=targets.host) AS has_baseline
           FROM targets WHERE ? IS NULL OR host=? ORDER BY rowid""",
        (host, host),
    ).fetchall()


def save_target(con, host, port, path, https, tcp, interval_s=None):
    """Add or update a target. Returns True if it already existed; its history and baseline are kept."""
    with con:
        existed = con.execute("SELECT 1 FROM targets WHERE host=?", (host,)).fetchone() is not None
        con.execute(
            """INSERT INTO targets(host,port,path,https,tcp,interval_s,created_at) VALUES(?,?,?,?,?,?,?)
               ON CONFLICT(host) DO UPDATE SET port=excluded.port, path=excluded.path, https=excluded.https,
                 tcp=excluded.tcp, interval_s=excluded.interval_s""",
            (host, port, path, int(https), int(tcp), interval_s, now()),
        )
    return existed


def set_enabled(con, host, enabled):
    with con:
        return con.execute("UPDATE targets SET enabled=? WHERE host=?", (int(enabled), host)).rowcount > 0


def remove_target(con, host):
    with con:
        con.execute("DELETE FROM findings WHERE audit_id IN (SELECT id FROM audits WHERE host=?)", (host,))
        for table in ("results", "history", "alerts", "scans", "baselines", "audits"):
            con.execute(f"DELETE FROM {table} WHERE host=?", (host,))
        return con.execute("DELETE FROM targets WHERE host=?", (host,)).rowcount > 0


# --- results and history ----------------------------------------------------

def has_real_result(con, host, kind):
    """True if this check ever produced something other than ERROR."""
    return con.execute(
        "SELECT 1 FROM history WHERE host=? AND kind=? AND state<>'ERROR' LIMIT 1", (host, kind)
    ).fetchone() is not None


def record(con, host, kind, state, ok, line, latency_ms=None):
    """Store a result. Returns the previous non-ERROR outcome: True, False, or None if there is none.

    Reading and writing share one transaction, so two processes cannot both see the same transition.
    Returns "gone" if the target was removed while its check was running.
    """
    con.execute("BEGIN IMMEDIATE")
    with con:
        if not con.execute("SELECT 1 FROM targets WHERE host=?", (host,)).fetchone():
            return "gone"
        prev = con.execute(
            "SELECT ok FROM history WHERE host=? AND kind=? AND state<>'ERROR' ORDER BY id DESC LIMIT 1", (host, kind)
        ).fetchone()
        at = now()
        con.execute("REPLACE INTO results VALUES(?,?,?,?)", (host, kind, at, line))
        con.execute(
            "INSERT INTO history(host,kind,at,ok,data,latency_ms,state) VALUES(?,?,?,?,?,?,?)",
            (host, kind, at, int(ok), line, latency_ms, state),
        )
    return None if prev is None else bool(prev["ok"])


def uptime_rows(con, host=None):
    """All-time uptime per target. ERROR results are not counted."""
    return con.execute(
        """SELECT t.host, COUNT(h.id) AS total, COALESCE(SUM(h.ok), 0) AS up_count
           FROM targets t LEFT JOIN history h ON h.host=t.host AND h.kind='check' AND h.state<>'ERROR'
           WHERE ? IS NULL OR t.host=? GROUP BY t.host ORDER BY t.host""",
        (host, host),
    ).fetchall()


def latest_results(con):
    return con.execute("SELECT host,kind,at,data FROM results ORDER BY host,kind").fetchall()


def history_rows(con, host=None, kind=None, limit=20, since=None, until=None, offset=0):
    return con.execute(
        """SELECT id,at,host,kind,state,latency_ms,data FROM history
           WHERE (? IS NULL OR host=?) AND (? IS NULL OR kind=?) AND (? IS NULL OR at>=?) AND (? IS NULL OR at<?)
           ORDER BY id DESC LIMIT ? OFFSET ?""",
        (host, host, kind, kind, since, since, until, until, limit, offset),
    ).fetchall()


def overview(con):
    """One dictionary per target with everything the dashboard shows."""
    day, week = _ago(days=1), _ago(days=7)
    stats = {
        r["host"]: r
        for r in con.execute(
            """SELECT host, COUNT(*) AS n_all, SUM(ok) AS up_all,
                      SUM(at>=?) AS n_7d, SUM(CASE WHEN at>=? THEN ok ELSE 0 END) AS up_7d,
                      SUM(at>=?) AS n_24h, SUM(CASE WHEN at>=? THEN ok ELSE 0 END) AS up_24h
               FROM history WHERE kind='check' AND state<>'ERROR' GROUP BY host""",
            (week, week, day, day),
        )
    }
    out = []
    for t in get_targets(con):
        host, s = t["host"], stats.get(t["host"])
        last = con.execute(
            "SELECT at,state,latency_ms,data FROM history WHERE host=? AND kind='check' ORDER BY id DESC LIMIT 1", (host,)
        ).fetchone()
        streak = con.execute(
            """SELECT COUNT(*) AS n FROM history WHERE host=? AND kind='check' AND state='DOWN' AND id >
                 COALESCE((SELECT MAX(id) FROM history WHERE host=? AND kind='check' AND state='UP'), 0)""",
            (host, host),
        ).fetchone()["n"]

        def pct(window, s=s):
            return 100.0 * s[f"up_{window}"] / s[f"n_{window}"] if s and s[f"n_{window}"] else None

        out.append({
            "host": host, "port": t["port"], "path": t["path"], "https": bool(t["https"]), "tcp": bool(t["tcp"]),
            "type": "TCP" if t["tcp"] else "HTTPS" if t["https"] else "HTTP",
            "enabled": bool(t["enabled"]), "interval_s": t["interval_s"],
            "state": "DISABLED" if not t["enabled"] else last["state"] if last else "PENDING",
            "latency_ms": last["latency_ms"] if last else None,
            "last_check": last["at"] if last else None, "detail": last["data"] if last else "",
            "up_24h": pct("24h"), "up_7d": pct("7d"), "up_all": pct("all"), "streak": streak,
        })
    return out


def purge_history(con, days):
    """Delete history older than days. The newest real result per check stays, because alerts compare against it."""
    if days <= 0:
        return 0
    with con:
        con.execute("DELETE FROM scans WHERE at<? AND id NOT IN (SELECT MAX(id) FROM scans GROUP BY host)", (_ago(days=days),))
        con.execute("DELETE FROM audits WHERE at<? AND id NOT IN (SELECT MAX(id) FROM audits GROUP BY url)", (_ago(days=days),))
        con.execute("DELETE FROM findings WHERE audit_id NOT IN (SELECT id FROM audits)")
        return con.execute(
            """DELETE FROM history WHERE at<? AND id NOT IN
                 (SELECT MAX(id) FROM history WHERE state<>'ERROR' GROUP BY host, kind)""",
            (_ago(days=days),),
        ).rowcount


# --- discovery, scans and baselines -----------------------------------------

def save_hosts(con, hosts):
    with con:
        con.executemany(
            """INSERT INTO hosts VALUES(:host,:hostname,:latency_ms,:method,:mac,:at,:at)
               ON CONFLICT(host) DO UPDATE SET hostname=excluded.hostname, latency_ms=excluded.latency_ms,
                 method=excluded.method, mac=excluded.mac, last_seen=excluded.last_seen""",
            [{**h, "at": now()} for h in hosts],
        )


def host_rows(con):
    return con.execute("SELECT * FROM hosts ORDER BY last_seen DESC, host").fetchall()


def _save_snapshot(con, table, host, snap):
    with con:
        con.execute(f"INSERT INTO {table}(host,at,data) VALUES(?,?,?)", (host, now(), json.dumps(snap)))


def _last_snapshot(con, table, host):
    row = con.execute(f"SELECT at,data FROM {table} WHERE host=? ORDER BY id DESC LIMIT 1", (host,)).fetchone()
    return {**json.loads(row["data"]), "at": row["at"]} if row else None


def save_scan(con, host, snap):
    _save_snapshot(con, "scans", host, snap)


def last_scan(con, host):
    return _last_snapshot(con, "scans", host)


def save_baseline(con, host, snap):
    """Add a baseline. The newest one is used; older ones are kept."""
    _save_snapshot(con, "baselines", host, {k: v for k, v in snap.items() if k != "at"})


def get_baseline(con, host):
    return _last_snapshot(con, "baselines", host)


# --- audits -----------------------------------------------------------------

def save_audit(con, report):
    """Store a report. Returns its id."""
    rest = {k: v for k, v in report.items() if k not in ("findings", "host", "url", "at", "grade", "score")}
    with con:
        number = con.execute(
            "INSERT INTO audits(host,url,at,grade,score,data) VALUES(?,?,?,?,?,?)",
            (report["host"], report["url"], report["at"], report["grade"], report["score"], json.dumps(rest)),
        ).lastrowid
        con.executemany(
            "INSERT INTO findings(audit_id,severity,check_id,title,evidence,remediation) VALUES(?,?,?,?,?,?)",
            [(number, f["severity"], f["check"], f["title"], f["evidence"], f["remediation"]) for f in report["findings"]],
        )
    return number


def audit_rows(con, limit=50):
    return con.execute("SELECT id,url,at,grade,score FROM audits ORDER BY id DESC LIMIT ?", (limit,)).fetchall()


def load_audit(con, number):
    """Return a stored report, or None."""
    row = con.execute("SELECT * FROM audits WHERE id=?", (number,)).fetchone()
    if not row:
        return None
    findings = con.execute(
        "SELECT severity, check_id AS 'check', title, evidence, remediation FROM findings WHERE audit_id=? ORDER BY id", (number,)
    )
    return {**{k: row[k] for k in ("host", "url", "at", "grade", "score")}, **json.loads(row["data"]),
            "findings": [dict(f) for f in findings]}


# --- alerts -----------------------------------------------------------------

def add_alert(con, host, kind, event, delivered, detail):
    with con:
        con.execute(
            "INSERT INTO alerts(at,host,kind,event,delivered,detail) VALUES(?,?,?,?,?,?)",
            (now(), host, kind, event, int(delivered), detail),
        )


def alert_rows(con, limit=200):
    return con.execute("SELECT at,host,kind,event,delivered,detail FROM alerts ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
