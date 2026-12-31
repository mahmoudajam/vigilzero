import io
import socket
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from vigilzero import checks, cli


class AuditorTests(unittest.TestCase):
    def test_scope(self):
        self.assertEqual(checks.resolve("127.0.0.1"), "127.0.0.1")
        with self.assertRaises(ValueError):
            checks.resolve("8.8.8.8")

    def test_check_baseline_and_drift(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = ["--data-dir", str(Path(tmp))]
            buf = io.StringIO()
            with socket.socket() as s:
                s.bind(("127.0.0.1", 0))
                s.listen(20)
                port = s.getsockname()[1]
                with redirect_stdout(buf):
                    self.assertEqual(cli.main(d + ["add", "127.0.0.1", "--tcp", "--port", str(port)]), 0)
                    self.assertEqual(cli.main(d + ["check"]), 0)
                    self.assertEqual(cli.main(d + ["baseline", "--ports", str(port)]), 0)
                    self.assertEqual(cli.main(d + ["scan"]), 0)
            with redirect_stdout(buf):
                self.assertEqual(cli.main(d + ["scan"]), 1)
            self.assertIn("no_longer_open", buf.getvalue())
