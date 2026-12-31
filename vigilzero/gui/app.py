"""Main window and GUI entry point."""
import sys
from contextlib import closing
from pathlib import Path

from PySide6.QtCore import Qt, QTimer, Signal
from PySide6.QtWidgets import QApplication, QLabel, QMainWindow, QMessageBox, QTabWidget

from .. import db, service
from . import theme
from .auditor import AuditorTab
from .dashboard import DashboardTab
from .history import HistoryTab
from .packets import PacketsTab
from .scanner import ScannerTab
from .settings import SettingsTab
from .workers import Jobs

REFRESH_MS = 200  # at most 5 table updates per second


class MainWindow(QMainWindow):
    # Emitted from worker threads; Qt queues them onto the GUI thread.
    result_ready = Signal(object)
    problem = Signal(str)

    def __init__(self, data):
        super().__init__()
        self.data = Path(data)
        self.setWindowTitle("vigilzero")
        self.resize(1180, 760)
        self.jobs = Jobs(self)
        self.monitor = service.Monitor(self.data, on_result=self.result_ready.emit, on_error=self.problem.emit)
        self._stopping = self._loading = self._again = False

        self.tabs = QTabWidget()
        self.tabs.setDocumentMode(True)
        self.dashboard, self.scanner = DashboardTab(self), ScannerTab(self)
        self.auditor, self.history, self.settings = AuditorTab(self), HistoryTab(self), SettingsTab(self)
        self.capture_label = QLabel("Capture: checking")
        self.packets = PacketsTab(self)
        for widget, title in (
            (self.dashboard, "Dashboard / Uptime"),
            (self.scanner, "Network Scanner && Drift"),
            (self.auditor, "Web Auditor"),
            (self.packets, "Packet Monitor"),
            (self.history, "History && Alerts"),
            (self.settings, "Settings && Scope"),
        ):
            self.tabs.addTab(widget, title)
        self.setCentralWidget(self.tabs)
        self.tabs.currentChanged.connect(lambda _: self.refresh())

        path = QLabel(f"DB: {self.data / db.DB_NAME}")
        path.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        self.workers_label = QLabel("Workers: 0")
        self.statusBar().addWidget(path, 1)
        for label in (QLabel("Scope: Private + allow.txt"), self.capture_label, self.workers_label):
            self.statusBar().addPermanentWidget(label)

        self.result_ready.connect(self.on_result)
        self.problem.connect(self.show_problem)
        self._refresh_timer = QTimer(self, singleShot=True, interval=REFRESH_MS)
        self._refresh_timer.timeout.connect(self._load)
        self._status_timer = QTimer(self, interval=500)
        self._status_timer.timeout.connect(self._update_status)
        self._status_timer.start()
        self.refresh()
        self.jobs.run(self._read_autostart, lambda on: on and self.toggle_monitor(), self.show_problem)

    # --- data refresh ---
    def refresh(self):
        """Ask for a refresh. Many requests in a short time become one."""
        if not self._refresh_timer.isActive():
            self._refresh_timer.start()

    def _load(self):
        if self._loading:
            self._again = True
            return
        self._loading = True

        def work():
            with closing(db.connect(self.data)) as con:
                return db.overview(con)

        self.jobs.run(work, self._loaded, self._load_failed)

    def _loaded(self, rows):
        self._loading = False
        self.dashboard.show_rows(rows)
        self.history.set_hosts([r["host"] for r in rows])
        if self.tabs.currentWidget() is self.history:
            self.history.refresh()
        if self._again:
            self._again = False
            self.refresh()

    def _load_failed(self, message):
        self._loading = False
        self.show_problem(message)

    def on_result(self, result):
        if result and result["warnings"]:
            self.show_problem(result["warnings"][0])
        self.refresh()

    def show_problem(self, message):
        self.statusBar().showMessage(message, 10000)

    # --- monitoring ---
    def _read_autostart(self):
        with closing(db.connect(self.data)) as con:
            return db.get_setting(con, "monitoring") == "1"

    def toggle_monitor(self):
        start = not self.monitor.running
        if start:
            self.monitor.start()
        else:
            self.monitor.request_stop()
            self._stopping = True

        def remember():
            with closing(db.connect(self.data)) as con:
                db.set_setting(con, "monitoring", int(start))

        self.jobs.run(remember, None, self.show_problem)
        self._update_status()

    def _update_status(self):
        running = self.monitor.running
        self._stopping = self._stopping and running
        self.dashboard.set_monitoring(running and not self._stopping)
        self.dashboard.monitor_button.setEnabled(not self._stopping)
        self.workers_label.setText(f"Workers: {self.jobs.active + self.monitor.active}")

    def closeEvent(self, event):
        self.hide()
        self._status_timer.stop()
        self._refresh_timer.stop()
        self.monitor.request_stop()
        self.packets.request_stop()
        self.jobs.shutdown()
        self.packets.close_capture()
        self.monitor.stop()
        super().closeEvent(event)


def _report_crash(kind, error, tb):
    sys.__excepthook__(kind, error, tb)
    QMessageBox.critical(None, "vigilzero", f"Unexpected error: {kind.__name__}: {error}")


def run(data):
    app = QApplication.instance() or QApplication(["vigilzero"])
    app.setApplicationName("vigilzero")
    theme.apply(app)
    sys.excepthook = _report_crash
    try:
        db.connect(data).close()
    except Exception as e:
        QMessageBox.critical(None, "vigilzero", f"Cannot open the database in {data}:\n{e}")
        return 1
    window = MainWindow(data)
    window.show()
    return app.exec()
