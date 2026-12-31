"""Shared helpers: loopback servers and temporary data folders."""
import contextlib
import http.server
import json
import tempfile
import threading
from pathlib import Path


@contextlib.contextmanager
def data_dir():
    with tempfile.TemporaryDirectory(prefix="vigilzero test ") as tmp:
        yield Path(tmp)


@contextlib.contextmanager
def http_server(status=200, headers=None, received=None):
    """Loopback server answering GET and POST with one fixed response."""

    class Handler(http.server.BaseHTTPRequestHandler):
        def _answer(self):
            length = int(self.headers.get("Content-Length", "0"))
            body = self.rfile.read(length)
            if received is not None:
                received.append(json.loads(body) if body else self.path)
            self.send_response(status)
            for key, value in (headers or {}).items():
                self.send_header(key, value)
            self.send_header("Content-Length", "0")
            self.end_headers()

        do_GET = do_POST = _answer

        def log_message(self, *args):
            pass

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
    thread.start()
    try:
        yield server.server_port
    finally:
        server.shutdown()
        server.server_close()
        thread.join(5)
