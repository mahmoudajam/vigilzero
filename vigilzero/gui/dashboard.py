"""Dashboard / Uptime tab."""
from contextlib import closing

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QComboBox, QDialog, QDialogButtonBox, QFormLayout, QFrame, QHBoxLayout, QLabel, QLineEdit, QMessageBox, QPushButton,
    QSpinBox, QVBoxLayout, QWidget,
)

from .. import db, service
from .models import Table, local_time


def _pct(value):
    return "—" if value is None else f"{value:.2f}%"


COLUMNS = [
    ("state", "Status", None), ("host", "Host", None), ("type", "Type", None), ("port", "Port", None),
    ("latency_ms", "Latency", lambda v: "—" if v is None else f"{v} ms"),
    ("up_24h", "24 h", _pct), ("up_7d", "7 days", _pct), ("up_all", "All time", _pct),
    ("streak", "Failures in a row", None), ("last_check", "Last check", local_time),
    ("interval_s", "Interval", lambda v: f"{v} s" if v else "global"),
]


class TargetDialog(QDialog):
    def __init__(self, parent=None, row=None):
        super().__init__(parent)
        self.setWindowTitle("vigilzero - edit target" if row else "vigilzero - add target")
        self.setMinimumWidth(420)
        self.host = QLineEdit(row["host"] if row else "")
        self.host.setPlaceholderText("192.168.1.10 or server.local")
        self.host.setReadOnly(bool(row))
        self.type = QComboBox()
        self.type.addItems(["HTTPS", "HTTP", "TCP"])
        self.port = QSpinBox()
        self.port.setRange(1, 65535)
        self.port.setValue(443)
        self.path = QLineEdit("/")
        self.interval = QSpinBox()
        self.interval.setRange(0, service.MAX_INTERVAL)
        self.interval.setSuffix(" s")
        self.interval.setSpecialValueText("Global interval")
        if row:
            self.type.setCurrentText(row["type"])
            self.port.setValue(row["port"])
            self.path.setText(row["path"] or "/")
            self.interval.setValue(row["interval_s"] or 0)
        self.type.currentTextChanged.connect(self._type_changed)
        self.path.setEnabled(self.type.currentText() != "TCP")
        self.problem = QLabel()
        self.problem.setObjectName("warning")
        self.problem.setWordWrap(True)
        self.problem.hide()
        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Save | QDialogButtonBox.StandardButton.Cancel)
        buttons.accepted.connect(self.accept)
        buttons.rejected.connect(self.reject)
        form = QFormLayout(self)
        for label, field in (("Host", self.host), ("Type", self.type), ("Port", self.port), ("Path", self.path),
                             ("Check every", self.interval)):
            form.addRow(label, field)
        form.addRow(self.problem)
        form.addRow(buttons)

    def _type_changed(self, kind):
        self.path.setEnabled(kind != "TCP")
        if self.port.value() in (80, 443) and kind != "TCP":
            self.port.setValue(443 if kind == "HTTPS" else 80)

    def values(self):
        kind = self.type.currentText()
        return {"host": self.host.text().strip(), "port": self.port.value(), "path": self.path.text().strip() or "/",
                "https": kind != "HTTP", "tcp": kind == "TCP", "interval_s": self.interval.value() or None}

    def accept(self):
        v = self.values()
        try:
            service.validate_target(v["host"], v["port"], v["path"], v["interval_s"])
        except ValueError as e:
            self.problem.setText(str(e))
            self.problem.show()
            return
        super().accept()


class DashboardTab(QWidget):
    def __init__(self, window):
        super().__init__()
        self.window_ = window
        self._checking = set()
        layout = QVBoxLayout(self)
        layout.setContentsMargins(16, 16, 16, 12)
        layout.setSpacing(12)

        cards = QHBoxLayout()
        self.counts = {}
        for key, title in (("UP", "Up"), ("DOWN", "Down"), ("ERROR", "Error"), ("DISABLED", "Disabled")):
            card = QFrame()
            card.setObjectName("card")
            box = QVBoxLayout(card)
            value, label = QLabel("0"), QLabel(title)
            value.setObjectName("cardValue")
            label.setObjectName("cardTitle")
            box.addWidget(value)
            box.addWidget(label)
            cards.addWidget(card)
            self.counts[key] = value
        layout.addLayout(cards)

        bar = QHBoxLayout()
        self.buttons = {}
        for name, slot in (("Add", self.add), ("Edit", self.edit), ("Disable", self.toggle), ("Remove", self.remove),
                           ("Check now", self.check_now)):
            button = QPushButton(name)
            button.clicked.connect(slot)
            bar.addWidget(button)
            self.buttons[name] = button
        bar.addStretch()
        self.search = QLineEdit()
        self.search.setPlaceholderText("Filter targets")
        self.search.setClearButtonEnabled(True)
        self.search.setMaximumWidth(220)
        bar.addWidget(self.search)
        self.monitor_button = QPushButton("Start monitoring")
        self.monitor_button.clicked.connect(window.toggle_monitor)
        bar.addWidget(self.monitor_button)
        layout.addLayout(bar)

        self.table = Table(COLUMNS, stretch="host")
        self.search.textChanged.connect(self.table.proxy.setFilterFixedString)
        self.table.selectionModel().selectionChanged.connect(self._sync_buttons)
        self.table.doubleClicked.connect(self.edit)
        layout.addWidget(self.table, 1)
        self.message = QLabel("No targets yet. Choose Add to monitor your first host.")
        self.message.setObjectName("hint")
        self.message.setWordWrap(True)
        self.message.setTextFormat(Qt.TextFormat.PlainText)  # shows text that came from servers
        layout.addWidget(self.message)
        self._sync_buttons()

    def show_rows(self, rows):
        self.table.set_rows(rows)
        for state, label in self.counts.items():
            label.setText(str(sum(r["state"] == state for r in rows)))
        self._sync_buttons()

    def set_monitoring(self, running):
        self.monitor_button.setText("Stop monitoring" if running else "Start monitoring")

    def _sync_buttons(self, *_):
        row = self.table.current()
        for name in ("Edit", "Disable", "Remove"):
            self.buttons[name].setEnabled(row is not None)
        self.buttons["Disable"].setText("Enable" if row and not row["enabled"] else "Disable")
        self.buttons["Check now"].setText("Check now" if row else "Check all")
        if row:
            self.message.setText(f"{row['host']}: {row['detail'] or 'not checked yet'}")
        elif self.table.source.rows:
            self.message.setText("Select a target to see its last result.")
        else:
            self.message.setText("No targets yet. Choose Add to monitor your first host.")

    def _save(self, fn):
        """Run a database change in a worker, then refresh."""
        def work():
            with closing(db.connect(self.window_.data)) as con:
                return fn(con)

        self.window_.jobs.run(work, lambda _: self.window_.refresh(), self.window_.show_problem)

    def add(self):
        dialog = TargetDialog(self)
        if dialog.exec():
            v = dialog.values()
            if any(r["host"] == v["host"] for r in self.table.source.rows):
                self.window_.show_problem(f"{v['host']} is already a target. Select it and choose Edit.")
                return
            self._save(lambda con: db.save_target(con, **v))

    def edit(self, *_):
        row = self.table.current()
        if row:
            dialog = TargetDialog(self, row)
            if dialog.exec():
                v = dialog.values()
                self._save(lambda con: db.save_target(con, **v))

    def toggle(self):
        row = self.table.current()
        if row:
            self._save(lambda con: db.set_enabled(con, row["host"], not row["enabled"]))

    def remove(self):
        row = self.table.current()
        if row and QMessageBox.question(
            self, "vigilzero - remove target",
            f"Remove {row['host']} with all its results, history and alerts? This cannot be undone.",
        ) == QMessageBox.StandardButton.Yes:
            self._save(lambda con: db.remove_target(con, row["host"]))

    def check_now(self):
        row = self.table.current()
        hosts = [row["host"]] if row else [r["host"] for r in self.table.source.rows if r["enabled"]]
        window = self.window_
        for host in hosts:
            if host in self._checking:
                continue
            self._checking.add(host)

            def work(host=host):
                try:
                    with closing(db.connect(window.data)) as con:
                        found = db.get_targets(con, host)
                    return service.run_one(window.data, found[0], "check", cancel=window.jobs.cancel) if found else None
                finally:
                    self._checking.discard(host)

            window.jobs.run(work, window.on_result, window.show_problem)
