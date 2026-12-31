"""Optional read-only localhost page (`vigilzero serve`)."""
import html
import socket
from contextlib import closing
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from . import db, service


def render(data, interval):
    with closing(db.connect(data)) as con:
        rows = db.latest_results(con)
        uptime_rows = db.uptime_rows(con)
        hist_rows = db.history_rows(con, limit=25)
        url, problem = service.webhook_config(con, data)

    def table(title, heads, body, empty):
        cells = "".join("<tr>" + "".join(f"<td>{html.escape(str(v))}</td>" for v in r) + "</tr>" for r in body)
        cells = cells or f'<tr><td colspan="{len(heads)}">{empty}</td></tr>'
        head = "".join(f"<th>{h}" for h in heads)
        return f'<h2>{title}</h2><table border="1" cellpadding="6"><tr>{head}</tr>{cells}</table>'

    uptime = [
        (r["host"], f"{100.0 * r['up_count'] / r['total']:.2f}%" if r["total"] else "—", f"{r['up_count']}/{r['total']}")
        for r in uptime_rows
    ]
    hook = "not configured" if not url else "not used (URL rejected)" if problem else "configured"
    return (
        '<!doctype html><meta charset="utf-8"><meta http-equiv="refresh" content="15">'
        '<meta name="color-scheme" content="light dark"><title>vigilzero</title><body style="font-family:sans-serif">'
        f"<h1>vigilzero</h1><p>interval: {interval}s | webhook: {hook}</p>"
        + table("Uptime", ("host", "uptime", "checks up"), uptime, "No targets registered")
        + table("Latest", ("host", "check", "last run (UTC)", "result"), rows, "No checks run yet")
        + table(
            "Recent History (last 25)",
            ("time (UTC)", "host", "check", "result"),
            [(r["at"], r["host"], r["kind"], r["data"]) for r in hist_rows],
            "No history yet",
        )
    ).encode()


def make_handler(data, port, interval):
    allowed_hosts = {f"127.0.0.1:{port}", f"localhost:{port}"}
    if port == 80:
        allowed_hosts.update({"127.0.0.1", "localhost"})

    class Page(BaseHTTPRequestHandler):
        timeout = 15

        def do_GET(self):
            if self.headers.get("Host") not in allowed_hosts:
                return self.send_error(403)  # blocks DNS rebinding
            page = render(data, interval)
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(page)))
            self.end_headers()
            self.wfile.write(page)

        def log_message(self, *args):
            pass

    return Page


class Server(ThreadingHTTPServer):
    """Refuses to share its port. By default Windows would let a second program bind it and answer instead."""

    allow_reuse_address = False
    daemon_threads = True

    def server_bind(self):
        if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
            self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        super().server_bind()


def serve(data, port, interval, emit=print):
    server = Server(("127.0.0.1", port), make_handler(data, port, interval))

    def show(result):
        for warning in result["warnings"]:
            emit(warning)
        emit(f"{result['kind']:8} {result['host']}: {result['line']}")

    monitor = service.Monitor(data, ("check", "scan", "audit"), interval, on_result=show, on_error=emit)
    try:
        monitor.start()
        emit(f"dashboard: http://127.0.0.1:{port}  (Ctrl+C to stop)")
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        monitor.stop()
        server.server_close()
