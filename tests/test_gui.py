import os
import threading
import time
import unittest
from contextlib import closing
from unittest import mock

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

try:
    from PySide6.QtCore import QEvent
    from PySide6.QtWidgets import QApplication, QMessageBox

    from vigilzero.gui import app as gui
    from vigilzero.gui import auditor as gui_auditor
    from vigilzero.gui import packets as gui_packets
    from vigilzero.gui.dashboard import TargetDialog
    from vigilzero.gui.scanner import address_key
except ImportError:
    gui = None

from tests.helpers import data_dir, http_server
from tests.test_sniffer import SAMPLES, FakeNpcap
from vigilzero import db, scope, sniffer

UP = {"up": True, "detail": "tcp open", "latency_ms": 3}


@unittest.skipIf(gui is None, "PySide6 is not installed")
class GuiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self):
        folder = data_dir()
        self.data = folder.__enter__()
        self.addCleanup(folder.__exit__, None, None, None)
        self.window = gui.MainWindow(self.data)
        self.addCleanup(self.close_window)
        self.window.show()
        self.wait(lambda: self.window.settings.editor.isEnabled())

    def close_window(self):
        self.window.close()
        self.window.deleteLater()  # otherwise every later style change also restyles this window
        self.app.sendPostedEvents(None, QEvent.Type.DeferredDelete)
        self.app.processEvents()

    def wait(self, condition, seconds=5):
        end = time.monotonic() + seconds
        while not condition():
            self.assertLess(time.monotonic(), end, "timed out")
            self.app.processEvents()
            time.sleep(0.005)

    def add(self, host="127.0.0.1"):
        with closing(db.connect(self.data)) as con:
            db.save_target(con, host, 80, "/", False, True)
        self.window.refresh()
        self.wait(lambda: any(r["host"] == host for r in self.window.dashboard.table.source.rows))

    def query(self, fn):
        with closing(db.connect(self.data)) as con:
            return fn(con)

    def test_every_tab_opens(self):
        self.assertEqual(self.window.windowTitle(), "vigilzero")
        self.assertEqual(self.window.tabs.count(), 6)
        for i in range(6):
            self.window.tabs.setCurrentIndex(i)
            self.app.processEvents()

    def test_check_now_updates_table_off_the_gui_thread(self):
        self.add()
        threads = []

        def fake(*a, **k):
            threads.append(threading.current_thread())
            return UP

        with mock.patch("vigilzero.checks.uptime", side_effect=fake):
            self.window.dashboard.check_now()
            self.wait(lambda: self.window.dashboard.counts["UP"].text() == "1")
        self.assertIsNot(threads[0], threading.main_thread())

    def test_toggle_and_remove(self):
        self.add()
        tab = self.window.dashboard
        tab.table.selectRow(0)
        tab.toggle()
        self.wait(lambda: tab.counts["DISABLED"].text() == "1")
        self.assertEqual(tab.buttons["Disable"].text(), "Enable")
        with mock.patch.object(QMessageBox, "question", return_value=QMessageBox.StandardButton.No):
            tab.remove()
        self.assertEqual(len(self.query(db.get_targets)), 1)
        with mock.patch.object(QMessageBox, "question", return_value=QMessageBox.StandardButton.Yes):
            tab.remove()
        self.wait(lambda: not tab.table.source.rows)
        self.assertEqual(self.query(db.get_targets), [])

    def test_dialog_rejects_bad_input(self):
        dialog = TargetDialog(self.window)
        dialog.host.setText("bad host")
        dialog.accept()
        self.assertEqual(dialog.result(), 0)
        self.assertFalse(dialog.problem.isHidden())
        dialog.host.setText("10.0.0.5")
        dialog.type.setCurrentText("HTTP")
        dialog.accept()
        self.assertEqual(dialog.result(), 1)
        self.assertEqual((dialog.values()["port"], dialog.values()["https"]), (80, False))

    def test_webhook_is_masked(self):
        tab = self.window.history
        self.window.tabs.setCurrentWidget(tab)
        tab.url.setText("http://example.com/SECRET")
        tab.save()
        self.assertIn("https://", tab.status.text())
        tab.url.setText("https://discord.com/api/webhooks/1/SECRET")
        tab.save()
        self.wait(lambda: tab.current.text() == "https://discord.com/api/webhooks/***/***")
        self.assertEqual(tab.url.text(), "")

    def test_settings_and_scope_are_saved(self):
        tab = self.window.settings
        tab.interval.setValue(30)
        tab.save()
        self.wait(lambda: tab.saved.text() != "")
        self.assertEqual(self.query(lambda con: db.get_int(con, "interval", 0)), 30)
        tab.editor.setPlainText("198.51.100.0/24\n10.0.0.0/99")
        tab.save_scope()
        self.assertIn("Line 2", tab.report.text())
        self.wait(lambda: "saved" in tab.report.text())
        self.assertEqual(scope.load_allow(self.data)[0], ["198.51.100.0/24"])

    def test_close_stops_running_work_quickly(self):
        self.add()
        entered = threading.Event()

        def slow(t, ip, cancel=None):
            entered.set()
            cancel.wait(10)
            raise scope.Cancelled()

        with mock.patch("vigilzero.checks.uptime", side_effect=slow):
            self.window.toggle_monitor()
            self.wait(entered.is_set)
            start = time.monotonic()
            self.window.close()
            self.assertLess(time.monotonic() - start, 2)
        self.assertFalse(self.window.monitor.running)
        self.assertFalse([t for t in threading.enumerate() if t.name.startswith("vigilzero")])

    def test_scan_then_baseline_then_accept(self):
        tab = self.window.scanner
        self.window.tabs.setCurrentWidget(tab)
        states = {80: "open", 81: "closed"}

        def fake(ip, ports, workers=64, cancel=None, progress=None):
            for p in ports if progress else ():
                progress(p, states[p])
            return {p: states[p] for p in ports}

        def scan():
            tab.scan()
            self.wait(lambda: tab.cancel is None and tab.snap is not None)

        with mock.patch("vigilzero.checks.scan", side_effect=fake), \
                mock.patch("vigilzero.scanner.grab_banner", return_value="<img src=x>"):
            tab.target.setText("127.0.0.1")
            tab.profile.setCurrentIndex(2)
            tab.ports.setText("80,81")
            scan()
            self.assertEqual(tab.port_table.proxy.rowCount(), 1)
            tab.show_closed.setChecked(True)
            self.assertEqual(tab.port_table.proxy.rowCount(), 2)
            tip = tab.port_table.source.data(tab.port_table.source.index(0, 0), gui.Qt.ItemDataRole.ToolTipRole)
            self.assertEqual(tip, "&lt;img src=x&gt;")
            self.assertFalse(tab.accept_button.isEnabled())
            tab.save_baseline()
            self.wait(tab.accept_button.isEnabled)
            states[81] = "open"
            scan()
            self.assertEqual([r["change"] for r in tab.drift_table.source.rows], ["opened"])
            tab.accept_baseline()
            self.wait(lambda: not tab.drift_table.source.rows)

    def test_scanner_input_errors_and_discovery(self):
        tab = self.window.scanner
        tab.target.setText("10.0.0.0/24")
        tab.scan()
        self.assertIn("Discover", tab.status.text())
        tab.target.setText("8.8.8.0/24")
        tab.discover()
        self.wait(lambda: tab.cancel is None)
        self.assertIn("outside", tab.status.text())
        found = {"host": "10.0.0.1", "hostname": "", "latency_ms": 1, "method": "ICMP", "mac": ""}
        with mock.patch("vigilzero.scanner.probe_host", return_value=found):
            tab.target.setText("10.0.0.1")
            tab.discover()
            self.wait(lambda: tab.hosts.source.rowCount() == 1)

    def test_addresses_sort_by_number(self):
        table = self.window.scanner.hosts
        table.set_rows([{"host": h, "host_sort": address_key(h)} for h in ("10.0.0.10", "10.0.0.2", "9.0.0.1")])
        table.sortByColumn(0, gui.Qt.SortOrder.AscendingOrder)
        shown = [table.proxy.index(i, 0).data() for i in range(3)]
        self.assertEqual(shown, ["9.0.0.1", "10.0.0.2", "10.0.0.10"])

    def test_audit_shows_findings_and_exports(self):
        tab = self.window.auditor
        self.window.tabs.setCurrentWidget(tab)
        tab.url.setText("ftp://x")
        tab.start()
        self.assertIn("http", tab.status.text())
        with http_server(200, {"Server": "x/1.0"}) as port:
            tab.url.setText(f"http://127.0.0.1:{port}/")
            tab.start()
            self.assertTrue(tab.stop_button.isEnabled())
            self.wait(lambda: tab.report is not None)
        self.assertTrue(tab.grade.text().startswith(tab.report["grade"]))
        ranks = [tab.table.proxy.index(i, 0).data() for i in range(tab.table.proxy.rowCount())]
        self.assertEqual(ranks, [f["severity"] for f in tab.report["findings"]])
        self.assertIn("What to do", tab.detail.toPlainText())
        for kind in ("json", "csv", "md"):
            target = self.data / f"report.{kind}"
            with mock.patch.object(gui_auditor.QFileDialog, "getSaveFileName", return_value=(str(target), "")):
                tab.export(kind)
            self.wait(lambda target=target: target.exists() and str(target) in tab.status.text())
        self.wait(lambda: tab.previous.count() == 2)
        tab.report = None
        tab._open_previous(1)
        self.wait(lambda: tab.report is not None)

    def packets_tab(self, possible, reason=""):
        tab = self.window.packets
        self.window.tabs.setCurrentWidget(tab)
        self.wait(lambda: tab.possible is not None)
        entry = {"id": "dev" if possible else None, "name": "Test", "ipv4": ["127.0.0.1"], "ipv6": ["::1"], "up": True,
                 "loopback": True}
        tab.show_interfaces((possible, reason, [entry]))
        return tab

    def test_capture_filter_details_and_export(self):
        tab = self.packets_tab(True)
        self.assertEqual(tab.badge.text(), "Live Packet Capture (Npcap)")
        with mock.patch("vigilzero.sniffer.load_npcap", return_value=FakeNpcap([SAMPLES["public"], SAMPLES["dns"]])):
            tab.start()
            self.wait(lambda: len(tab.model.rows) == 2)
            self.assertIn("running", self.window.capture_label.text())
            tab.toggle_pause()
            self.assertTrue(tab.capture.paused.is_set())
            tab.toggle_pause()
            tab.stop()
            self.wait(lambda: tab.capture is None, 2)
        tab.table.selectRow(0)
        shown = tab.layers.toPlainText() + tab.hex.toPlainText()
        self.assertIn("8.8.8.8", shown)
        self.assertIn("outside the authorized scope", shown)
        self.assertNotIn("SECRET", shown)
        tab.protocol.setCurrentText("DNS")
        self.wait(lambda: [p.app for p in tab.model.rows] == ["DNS"])
        tab.port.setText("x")
        self.wait(lambda: "port must be" in tab.status.text())
        tab.port.setText("53")
        target = self.data / "a.pcap"
        self.wait(lambda: "port must be" not in tab.status.text())
        with mock.patch.object(gui_packets.QFileDialog, "getSaveFileName", return_value=(str(target), "")):
            tab.export()
        self.wait(lambda: str(target) in tab.status.text())
        self.assertEqual(target.stat().st_size, 24 + 16 + len(SAMPLES["dns"]))
        tab.clear()
        self.assertEqual((len(tab.packets), len(tab.model.rows), tab.export_button.isEnabled()), (0, 0, False))

    def test_packet_list_stays_bounded_and_keeps_the_selection(self):
        tab = self.packets_tab(True)
        total = sniffer.MAX_PACKETS + 1000
        made = [sniffer.decode(SAMPLES["tcp"], 60, 1, sniffer.ScopeFilter(), 1.0, n + 1) for n in range(total)]
        tab.add_packets(made[:3000])
        tab.table.selectRow(2500)
        tab.add_packets(made[3000:])
        self.assertEqual((len(tab.packets), len(tab.model.rows)), (sniffer.MAX_PACKETS,) * 2)
        self.assertEqual((tab.model.rows[0].number, tab.model.rows[-1].number), (1001, total))
        self.assertEqual(tab.table.current().number, 2501)
        start = time.monotonic()
        tab.search.setText("secret")
        tab.apply_filter()
        self.assertEqual(len(tab.model.rows), sniffer.MAX_PACKETS)
        self.assertLess(time.monotonic() - start, 0.5)

    def test_capture_error_is_shown(self):
        tab = self.packets_tab(True)
        with mock.patch("vigilzero.sniffer.load_npcap", return_value=FakeNpcap(open_error=b"Access denied")):
            tab.start()
            self.wait(lambda: tab.capture is None)
        self.assertIn("Access denied", tab.status.text())
        self.assertTrue(tab.start_button.isEnabled())

    def test_fallback_lists_connections(self):
        tab = self.packets_tab(False, "Npcap is not installed")
        self.assertEqual(tab.badge.text(), "Connection Monitor Fallback — install Npcap for raw packets")
        self.assertEqual(tab.badge.palette().windowText().color().name(), "#c98a1b")
        self.assertFalse(tab.export_button.isEnabled())
        with http_server(200) as port:
            tab.port.setText("x")
            tab.start()
            self.assertFalse(tab.active)
            self.assertIn("port must be", tab.status.text())
            tab.port.setText(str(port))
            tab.start()  # at once, before the delay that follows typing
            self.assertFalse(tab._filter_timer.isActive())
            self.wait(lambda: any(r["state"] == "LISTEN" for r in tab.connections.source.rows))
            self.assertEqual({r["sport"] for r in tab.connections.source.rows}, {port})
            tab.stop()
        self.assertTrue(tab.start_button.isEnabled())

    def test_closing_ends_a_capture(self):
        tab, lib = self.packets_tab(True), FakeNpcap()
        with mock.patch("vigilzero.sniffer.load_npcap", return_value=lib):
            tab.start()
            time.sleep(0.05)
            start = time.monotonic()
            self.window.close()
        self.assertLess(time.monotonic() - start, 2)
        self.assertEqual(lib.closed, 1)
        self.assertFalse([t for t in threading.enumerate() if t.name == "vigilzero-capture"])

    def test_audit_can_be_stopped(self):
        tab = self.window.auditor

        def slow(t, allow, cancel):
            cancel.wait(10)
            raise scope.Cancelled()

        with mock.patch("vigilzero.auditor.audit", side_effect=slow):
            tab.url.setText("http://127.0.0.1/")
            tab.start()
            tab.stop()
            self.wait(lambda: tab.cancel is None, 2)
        self.assertIn("stopped", tab.status.text())

    def test_stop_and_close_end_a_scan_quickly(self):
        tab = self.window.scanner

        def slow(ip, port, timeout=3.0, cancel=None):
            cancel.wait(10)
            raise scope.Cancelled()

        with mock.patch("vigilzero.checks.port_state", side_effect=slow):
            tab.target.setText("127.0.0.1")
            tab.scan()
            self.assertTrue(tab.stop_button.isEnabled())
            start = time.monotonic()
            tab.stop()
            self.wait(lambda: tab.cancel is None)
            tab.scan()
            self.window.close()
            self.assertLess(time.monotonic() - start, 3)
        self.assertFalse([t for t in threading.enumerate() if t.name.startswith(("vigilzero-gui", "ThreadPool"))])


if __name__ == "__main__":
    unittest.main()
