"""Command line: arguments and printing only."""
import argparse
import json
import sqlite3
import sys
from contextlib import closing
from pathlib import Path

from . import auditor, checks, db, scanner, service, web
from .web import make_handler as _make_handler  # noqa: F401  (used by existing tests)

KINDS = ("check", "scan", "baseline", "audit")


def ports_arg(text):
    try:
        return scanner.parse_ports(text)
    except ValueError as e:
        raise argparse.ArgumentTypeError(str(e)) from None


def say(text):
    print(text, flush=True)


def run(data, kind, host=None, ports=None):
    """Run one check type on one target or every enabled target. Return True if all pass."""
    with closing(db.connect(data)) as con:
        rows = db.get_targets(con, host)
    if not rows:
        say("no matching targets (use: vigilzero add HOST)")
        return False
    if host is None:
        rows = [t for t in rows if t["enabled"]]
        if not rows:
            say("all targets are disabled (use: vigilzero enable HOST)")
            return False
    good, warned = True, set()
    if kind == "audit":
        for t in rows:
            if t["tcp"]:
                say(f"audit    {t['host']}: skipped, a TCP-only target has no web page")
        rows = [t for t in rows if not t["tcp"]]
        good = bool(rows)
    for t in rows:
        result = service.run_one(data, t, kind, ports)
        if result is None:
            continue
        for warning in result["warnings"]:
            if warning not in warned:
                warned.add(warning)
                say(warning)
        say(f"{kind:8} {result['host']}: {result['line']}")
        good &= result["ok"]
    return good


def discover(data, target):
    found = service.discover(data, target)
    for h in found:
        latency = "" if h["latency_ms"] is None else f"{h['latency_ms']} ms"
        say(f"{h['host']:15}  {latency:>7}  {h['method']:4}  {h['mac']:17}  {h['hostname']}".rstrip())
    say(f"{len(found)} host{'' if len(found) == 1 else 's'} found")
    return 0 if found else 1


def show_ports(data, host, ports):
    snap, changes = service.scan_host(data, host, ports)
    for row in scanner.port_rows(snap):
        if row["state"] != "closed":
            say(f"{row['port']:>5}  {row['state']:8}  {row['service']:13}  {row['banner']}".rstrip())
    say(f"{len(snap['open'])} open of {len(snap['scanned'])} scanned")
    if changes and any(changes.values()):
        say(f"drift: {json.dumps(changes)}")
        return 1
    return 0


def audit_url(data, url, kind, output):
    report = service.audit_url(data, url)
    if kind:
        text = auditor.export(report, kind)
        if output:
            Path(output).write_text(text, "utf-8", newline="")
            say(f"{report['grade']} {report['score']}/100, saved to {output}")
        else:
            say(text.rstrip("\n"))
    else:
        say(f"{report['final_url']}: grade {report['grade']}, {report['score']}/100")
        say(auditor.tls_line(report["tls"]))
        for f in report["findings"]:
            say(f"{f['severity']:8}  {f['title']}" + (f"  [{f['evidence']}]" if f["evidence"] else ""))
    return 0 if auditor.passed(report) else 1


def show_history(data, host=None, kind=None, limit=20):
    with closing(db.connect(data)) as con:
        uptime_rows = [r for r in db.uptime_rows(con, host) if r["total"]]
        rows = db.history_rows(con, host, kind, limit)
    for r in uptime_rows:
        say(f"uptime   {r['host']}: {100.0 * r['up_count'] / r['total']:.2f}% ({r['up_count']}/{r['total']} checks up)")
    if not rows and not uptime_rows:
        say("no history yet")
    for r in rows:
        say(f"{r['at']}  {r['host']}  {r['kind']:8}  {r['data']}")
    return 0


def manage_webhook(data, url=None, test=False, clear=False):
    if test:
        sent, status = service.send_test_alert(data)
        say("webhook: not configured" if status == "not configured" else f"webhook test: {'OK' if sent else 'FAIL'} ({status})")
        return 0 if sent else 1
    with closing(db.connect(data)) as con:
        if clear:
            db.set_setting(con, "webhook_url", None)
            say("webhook: cleared")
            return 0
        if url is not None:
            try:
                clean = checks.validate_webhook_url(url)
            except ValueError as e:
                say(f"webhook error: {e}")
                return 1
            db.set_setting(con, "webhook_url", clean)
            say(f"webhook: saved ({checks.mask_webhook_url(clean)})")
            return 0
        current, problem = service.webhook_config(con, data)
    say("webhook: not configured" if not current else f"webhook: {checks.mask_webhook_url(current)}")
    if problem:
        say(f"webhook warning: not used, {problem}")
    return 0


def change_target(data, a):
    with closing(db.connect(data)) as con:
        found = db.get_targets(con, a.host)
        if a.cmd == "remove":
            db.remove_target(con, a.host)
        elif a.cmd == "add":
            port = a.port or (80 if a.http else 443)
            service.validate_target(a.host, port, a.path, a.interval)
            if db.save_target(con, a.host, port, a.path, not a.http, a.tcp, a.interval):
                say(f"note: {a.host} already existed; settings updated, history kept")
        elif not found:
            say(f"no such target: {a.host}")
            return 1
        elif a.cmd == "edit":
            t = found[0]
            https, tcp = bool(t["https"]), bool(t["tcp"])
            if a.type:
                https, tcp = a.type != "http", a.type == "tcp"
            port = t["port"] if a.port is None else a.port
            path = t["path"] if a.path is None else a.path
            interval = t["interval_s"] if a.interval is None else (a.interval or None)
            service.validate_target(a.host, port, path, interval)
            db.save_target(con, a.host, port, path, https, tcp, interval)
        else:
            db.set_enabled(con, a.host, a.cmd == "enable")
    say(f"{a.cmd}: {a.host} (data: {data})")
    return 0


def build_parser():
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--data-dir", default=argparse.SUPPRESS, help="data folder (default: %%LOCALAPPDATA%%\\vigilzero)")
    ap = argparse.ArgumentParser(prog="vigilzero", parents=[common])
    sub = ap.add_subparsers(dest="cmd", required=True)
    helps = {
        "add": "add a target, or update an existing one", "edit": "change a target's settings",
        "remove": "delete a target and its history", "enable": "include a target in checks",
        "disable": "skip a target", "check": "uptime check", "scan": "compare open ports with the baseline",
        "baseline": "save open ports as the baseline",
        "discover": "find live hosts in an authorized range", "ports": "scan one host and show services",
        "audit": "grade a target, or any authorized URL",
        "history": "uptime % and recent results", "webhook": "show, set, test or clear the alert webhook",
        "serve": "read-only page on 127.0.0.1",
    }
    cmds = {n: sub.add_parser(n, parents=[common], help=h) for n, h in helps.items()}
    for n in ("add", "edit", "remove", "enable", "disable", "ports"):
        cmds[n].add_argument("host")
    cmds["audit"].add_argument("--format", choices=("json", "csv", "md"), help="with a URL: print the full report")
    cmds["audit"].add_argument("--output", metavar="FILE", help="with --format: write the report to a file")
    for n in (*KINDS, "history"):
        cmds[n].add_argument("host", nargs="?")
    cmds["add"].add_argument("--port", type=int)
    cmds["add"].add_argument("--path", default="/")
    cmds["add"].add_argument("--http", action="store_true")
    cmds["add"].add_argument("--tcp", action="store_true", help="TCP-only target")
    cmds["add"].add_argument("--interval", type=int, help="seconds between checks (default: global interval)")
    cmds["edit"].add_argument("--port", type=int)
    cmds["edit"].add_argument("--path")
    cmds["edit"].add_argument("--type", choices=("http", "https", "tcp"))
    cmds["edit"].add_argument("--interval", type=int, help="seconds between checks, 0 = global interval")
    cmds["discover"].add_argument("target", help="IP, CIDR range or host name")
    for n in ("baseline", "ports"):
        pick = cmds[n].add_mutually_exclusive_group()
        pick.add_argument("--ports", type=ports_arg, help="for example 22,80,8000-8100")
        pick.add_argument("--profile", choices=tuple(scanner.PROFILES), default="quick")
    cmds["history"].add_argument("--kind", choices=KINDS)
    cmds["history"].add_argument("--limit", type=int, default=20)
    cmds["webhook"].add_argument("url", nargs="?")
    cmds["webhook"].add_argument("--test", action="store_true")
    cmds["webhook"].add_argument("--clear", action="store_true")
    cmds["serve"].add_argument("--port", type=int, default=8000)
    cmds["serve"].add_argument("--interval", type=int, default=service.DEFAULT_INTERVAL)
    return ap


def gui_data_dir(argv):
    """Return the data folder if argv asks for the GUI (no subcommand), otherwise None."""
    if not argv:
        return db.default_data_dir()
    if len(argv) == 2 and argv[0] == "--data-dir":
        return Path(argv[1])
    if len(argv) == 1 and argv[0].startswith("--data-dir="):
        return Path(argv[0].split("=", 1)[1])
    return None


def main(argv=None):
    for stream in (sys.stdout, sys.stderr):
        # Text from servers may not fit the encoding of a console or pipe. Show \\uXXXX instead of failing.
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="backslashreplace")
    a = build_parser().parse_args(argv)
    data = Path(getattr(a, "data_dir", None) or db.default_data_dir())
    try:
        data.mkdir(parents=True, exist_ok=True)
        if a.cmd == "serve":
            web.serve(data, a.port, a.interval, say)
            return 0
        if a.cmd == "history":
            return show_history(data, a.host, a.kind, a.limit)
        if a.cmd == "webhook":
            return manage_webhook(data, a.url, a.test, a.clear)
        if a.cmd == "audit":
            if a.output and not a.format:
                raise ValueError("--output needs --format")
            if a.host and "://" in a.host:
                return audit_url(data, a.host, a.format, a.output)
            if a.format:
                raise ValueError("--format needs a URL, for example https://192.168.1.1/")
        if a.cmd in KINDS:
            ports = (a.ports or scanner.PROFILES[a.profile]) if a.cmd == "baseline" else None
            return 0 if run(data, a.cmd, a.host, ports) else 1
        if a.cmd == "discover":
            return discover(data, a.target)
        if a.cmd == "ports":
            return show_ports(data, a.host, a.ports or scanner.PROFILES[a.profile])
        return change_target(data, a)
    except (ValueError, OSError, RuntimeError, sqlite3.Error) as e:
        print(f"error: {e}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        return 130
