"""Network Scanner & Drift tab."""
import ipaddress
import threading
from contextlib import closing

from PySide6.QtCore import Qt, QTimer
from PySide6.QtWidgets import (
    QCheckBox, QComboBox, QHBoxLayout, QLabel, QLineEdit, QMessageBox, QProgressBar, QPushButton, QSpinBox, QSplitter,
    QVBoxLayout, QWidget,
)

from .. import db, scanner, service
from .models import Table, local_time

HOST_COLUMNS = [
    ("host", "Address", None), ("hostname", "Name", lambda v: v or "—"),
    ("latency_ms", "Latency", lambda v: "—" if v is None else f"{v} ms"), ("mac", "MAC", lambda v: v or "—"),
    ("method", "Found by", None), ("last_seen", "Last seen", local_time),
]
PORT_COLUMNS = [("port", "Port", None), ("state", "State", None), ("service", "Service", lambda v: v or "—"),
                ("banner", "Banner", lambda v: v or "—")]
DRIFT_COLUMNS = [("change", "Change", None), ("port", "Port", None), ("before", "Baseline", None), ("now", "Now", None)]


def address_key(ip):
    """Sorts addresses by number, so .2 comes before .10."""
    address = ipaddress.ip_address(ip)
    return f"{address.version}{int(address):032x}"


def drift_rows(changes):
    if not changes:
        return []
    rows = [{"change": "opened", "port": p, "before": "not open", "now": "open"} for p in changes["opened"]]
    rows += [{"change": "no longer open", "port": int(p), "before": "open", "now": s}
             for p, s in changes["no_longer_open"].items()]
    rows += [{"change": "banner changed", "port": int(p), "before": b["before"], "now": b["now"]}
             for p, b in changes.get("banner_changed", {}).items()]
    return sorted(rows, key=lambda r: r["port"])


class ScannerTab(QWidget):
    def __init__(self, window):
        super().__init__()
        self.window_ = window
        self.cancel = None  # set while a discovery or scan runs
        self.shown = None  # host whose ports are on screen
        self.snap = self.base = None
        self._lock = threading.Lock()
        self._live = {}  # results waiting for the next screen update
        self._done = self._total = 0

        layout = QVBoxLayout(self)
        layout.setContentsMargins(16, 16, 16, 12)
        layout.setSpacing(10)
        bar = QHBoxLayout()
        self.target = QLineEdit()
        self.target.setPlaceholderText("192.168.1.0/24, 192.168.1.10 or server.local")
        self.target.textEdited.connect(lambda _: self.hosts.clearSelection())
        self.discover_button, self.scan_button = QPushButton("Discover"), QPushButton("Scan")
        self.stop_button = QPushButton("Stop")
        self.profile = QComboBox()
        for label, value in (("Quick (26 ports)", "quick"), ("Web/DB (9 ports)", "web-db"), ("Custom", "custom")):
            self.profile.addItem(label, value)
        self.ports = QLineEdit("22,80,443,8000-8100")
        self.ports.setMaximumWidth(200)
        self.ports.setEnabled(False)
        self.profile.currentIndexChanged.connect(lambda _: self.ports.setEnabled(self.profile.currentData() == "custom"))
        self.workers = QSpinBox()
        self.workers.setRange(1, 128)
        self.workers.setValue(service.DEFAULT_WORKERS)
        self.workers.setPrefix("Workers ")
        self.discover_button.clicked.connect(self.discover)
        self.scan_button.clicked.connect(self.scan)
        self.stop_button.clicked.connect(self.stop)
        bar.addWidget(self.target, 1)
        for w in (self.discover_button, self.profile, self.ports, self.workers, self.scan_button, self.stop_button):
            bar.addWidget(w)
        layout.addLayout(bar)

        state = QHBoxLayout()
        self.status = self._text("Enter a range and choose Discover, or enter one host and choose Scan.")
        self.progress = QProgressBar()
        self.progress.setMaximumWidth(260)
        self.progress.hide()
        state.addWidget(self.status, 1)
        state.addWidget(self.progress)
        layout.addLayout(state)

        self.hosts = Table(HOST_COLUMNS)
        self.hosts.horizontalHeader().setMinimumSectionSize(70)
        self.hosts.selectionModel().selectionChanged.connect(self._host_selected)
        self.port_table = Table(PORT_COLUMNS, stretch="banner")
        self.port_table.proxy.hide_closed = True
        self.port_title = self._text("Ports", "heading")
        self.show_closed = QCheckBox("Show closed")
        self.show_closed.toggled.connect(self._toggle_closed)
        port_bar = QHBoxLayout()
        port_bar.addWidget(self.port_title, 1)
        port_bar.addWidget(self.show_closed)
        self.drift_table = Table(DRIFT_COLUMNS, stretch="now")
        self.drift_title = self._text("Drift", "heading")
        self.save_button, self.accept_button = QPushButton("Save Baseline"), QPushButton("Accept as New Baseline")
        self.save_button.setToolTip("Replace the baseline with exactly the ports in this scan")
        self.accept_button.setToolTip("Accept these changes. Ports this scan did not cover keep their baseline.")
        self.save_button.clicked.connect(self.save_baseline)
        self.accept_button.clicked.connect(self.accept_baseline)
        drift_bar = QHBoxLayout()
        drift_bar.addWidget(self.drift_title, 1)
        drift_bar.addWidget(self.save_button)
        drift_bar.addWidget(self.accept_button)

        top = QSplitter(Qt.Orientation.Horizontal)
        top.addWidget(self._box([self._text("Hosts", "heading")], self.hosts))
        top.addWidget(self._box([port_bar], self.port_table))
        top.setSizes([520, 620])
        split = QSplitter(Qt.Orientation.Vertical)
        split.addWidget(top)
        split.addWidget(self._box([drift_bar], self.drift_table))
        split.setSizes([400, 180])
        layout.addWidget(split, 1)

        self._timer = QTimer(self, interval=200)
        self._timer.timeout.connect(self._flush)
        self._sync()
        window.jobs.run(self._load, self._loaded, window.show_problem)

    @staticmethod
    def _text(text, name="hint"):
        label = QLabel(text)
        label.setObjectName(name)
        label.setTextFormat(Qt.TextFormat.PlainText)
        return label

    @staticmethod
    def _box(heads, table):
        box = QWidget()
        inner = QVBoxLayout(box)
        inner.setContentsMargins(0, 0, 0, 0)
        for head in heads:
            inner.addWidget(head) if isinstance(head, QWidget) else inner.addLayout(head)
        inner.addWidget(table, 1)
        return box

    # --- stored data ---
    def _load(self):
        with closing(db.connect(self.window_.data)) as con:
            rows = [{**dict(r), "host_sort": address_key(r["host"])} for r in db.host_rows(con)]
            return sorted(rows, key=lambda r: r["host_sort"]), db.get_int(con, "workers", service.DEFAULT_WORKERS)

    def _loaded(self, loaded):
        rows, workers = loaded
        self.hosts.set_rows(rows)
        self.workers.setValue(workers)

    def _reload_hosts(self):
        self.window_.jobs.run(self._load, lambda loaded: self.hosts.set_rows(loaded[0]), self.window_.show_problem)

    def _host_selected(self, *_):
        row = self.hosts.current()
        if row and self.cancel is None and row["host"] != self.shown:
            self.target.setText(row["host"])
            self._show_stored(row["host"])

    def _show_stored(self, host, message=None):
        self.shown = host

        def done(loaded):
            if self.shown == host and self.cancel is None:
                self._show(host, *loaded)
                if message:
                    self.status.setText(message)

        self.window_.jobs.run(lambda: service.last_scan(self.window_.data, host), done, self.window_.show_problem)

    def _show(self, host, snap, changes, base):
        self.shown, self.snap, self.base = host, snap, base
        rows = scanner.port_rows(snap) if snap else []
        self.port_table.set_rows(rows)
        when = f", scanned {local_time(snap['at'])}" if snap and snap.get("at") else ""
        self.port_title.setText(f"Ports on {host}{when}" if snap else f"Ports on {host}: not scanned yet")
        self.drift_table.set_rows(drift_rows(changes))
        count = self.drift_table.source.rowCount()
        if not base:
            self.drift_title.setText("Drift: no baseline for this host yet")
        elif not snap:
            self.drift_title.setText("Drift: scan this host to compare it with its baseline")
        else:
            skipped = len(set(snap["scanned"]) - set(base["scanned"]))
            note = f" ({skipped} scanned ports are not in the baseline)" if skipped else ""
            self.drift_title.setText(f"Drift: {count or 'no'} change{'' if count == 1 else 's'} since the baseline of "
                                     f"{local_time(base['at'])}{note}")
        self._sync()

    def _toggle_closed(self, shown):
        self.port_table.proxy.hide_closed = not shown
        self.port_table.proxy.invalidate()

    # --- running ---
    def _sync(self):
        busy = self.cancel is not None
        for w in (self.discover_button, self.scan_button, self.target):
            w.setEnabled(not busy)
        self.stop_button.setEnabled(busy and not self.cancel.is_set())
        self.save_button.setEnabled(not busy and bool(self.snap))
        self.accept_button.setEnabled(not busy and bool(self.base) and bool(self.snap))

    def _begin(self, message):
        self.cancel = self.window_.jobs.new_cancel()
        self._live, self._done, self._total = {}, 0, 0
        self.status.setText(message)
        self.progress.setRange(0, 0)
        self.progress.show()
        self._timer.start()
        self._sync()
        return self.cancel

    def _end(self, message):
        self._timer.stop()
        self.cancel = None
        self.progress.hide()
        self.status.setText(message)
        self._sync()

    def _flush(self):
        """Copy live results to the screen, five times a second at most."""
        with self._lock:
            live, done, total = {k: dict(v) for k, v in self._live.items()}, self._done, self._total
        if total:
            self.progress.setRange(0, total)
            self.progress.setValue(done)
        if self.shown is not None and self.snap is None:
            self.port_table.set_rows([live[k] for k in sorted(live)])

    def stop(self):
        if self.cancel is not None:
            self.cancel.set()
            self.status.setText("Stopping...")
            self._sync()

    def discover(self):
        text = self.target.text().strip()
        if not text:
            self.status.setText("Enter an address, a range such as 192.168.1.0/24, or a host name.")
            return
        workers, data = self.workers.value(), self.window_.data
        cancel = self._begin(f"Looking for hosts in {text}...")

        def progress(done, total, host):
            with self._lock:
                self._done, self._total = done, total

        def done(found):
            self._end(f"{len(found)} host{'' if len(found) == 1 else 's'} found in {text}.")
            self._reload_hosts()

        self.window_.jobs.run(lambda: service.discover(data, text, workers, cancel, progress), done, self._end,
                              lambda _: self._end("Discovery stopped. Nothing was saved."))

    def scan(self):
        row = self.hosts.current()
        host = row["host"] if row else self.target.text().strip()
        try:
            kind = self.profile.currentData()
            ports = scanner.PROFILES.get(kind) or scanner.parse_ports(self.ports.text())
            if not host or "/" in host:
                raise ValueError("Select a host from the list or enter one address. Use Discover for a range.")
        except ValueError as e:
            self.status.setText(str(e))
            return
        workers, data = self.workers.value(), self.window_.data
        cancel = self._begin(f"Scanning {len(ports)} ports on {host}...")
        self._total = len(ports)
        self.shown, self.snap, self.base = host, None, None
        self.port_table.set_rows([])
        self.drift_table.set_rows([])
        self.port_title.setText(f"Ports on {host}")
        self.drift_title.setText("Drift")
        self._sync()

        def progress(event, port, value):
            with self._lock:
                if event == "state":
                    self._done += 1
                    if value == "closed":  # shown once the scan ends; a full scan has tens of thousands
                        return
                state, banner = (value, "") if event == "state" else ("open", value)
                self._live[port] = {"port": port, "state": state, "banner": banner,
                                    "service": scanner.service_name(port, banner)}

        def done(result):
            snap, _ = result
            self._end("")
            self._show_stored(host, f"{len(snap['open'])} of {len(snap['scanned'])} ports open on {host}.")

        def ended(message):
            self._end(message)
            self._show_stored(host, message)

        self.window_.jobs.run(lambda: service.scan_host(data, host, ports, workers, cancel, progress), done, ended,
                              lambda _: ended("Scan stopped. Showing the last completed scan."))

    # --- baseline ---
    def _store(self, accept, message):
        host, snap, data = self.shown, self.snap, self.window_.data
        self.window_.jobs.run(lambda: service.save_baseline(data, host, snap, accept),
                              lambda _: self._show_stored(host, message), self.window_.show_problem)

    def save_baseline(self):
        if self.base and QMessageBox.question(
            self, "vigilzero - replace baseline",
            f"Replace the baseline for {self.shown}? The new one covers only the {len(self.snap['scanned'])} ports in this scan.",
        ) != QMessageBox.StandardButton.Yes:
            return
        self._store(False, f"Baseline saved for {self.shown}.")

    def accept_baseline(self):
        self._store(True, f"Changes accepted for {self.shown}.")
