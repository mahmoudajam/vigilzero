"""History & Alerts tab."""
from contextlib import closing
from datetime import datetime, timezone

from PySide6.QtCore import QDate, Qt
from PySide6.QtWidgets import (
    QCheckBox, QComboBox, QDateEdit, QHBoxLayout, QLabel, QLineEdit, QPushButton, QSplitter, QVBoxLayout, QWidget,
)

from .. import checks, db, service
from .models import Table, local_time

PAGE = 200


def _utc(date):
    """Start of a local calendar day as the UTC text stored in the database."""
    moment = datetime(date.year(), date.month(), date.day()).astimezone(timezone.utc)
    return moment.isoformat(timespec="seconds")


class HistoryTab(QWidget):
    def __init__(self, window):
        super().__init__()
        self.window_ = window
        self.page = 0
        self._loading = self._again = False
        layout = QVBoxLayout(self)
        layout.setContentsMargins(16, 16, 16, 12)
        layout.setSpacing(10)

        layout.addWidget(self._heading("Webhook alerts"))
        hook = QHBoxLayout()
        self.current = QLabel("not configured")
        self.url = QLineEdit()
        self.url.setPlaceholderText("New webhook URL (https://...)")
        self.url.setEchoMode(QLineEdit.EchoMode.Password)
        hook.addWidget(self.current)
        hook.addWidget(self.url, 1)
        self.test_button = QPushButton("Send Test Alert")
        for button, slot in ((QPushButton("Save"), self.save), (QPushButton("Clear"), self.clear), (self.test_button, self.test)):
            button.clicked.connect(slot)
            hook.addWidget(button)
        layout.addLayout(hook)
        self.status = QLabel()
        self.status.setObjectName("hint")
        self.status.setTextFormat(Qt.TextFormat.PlainText)  # may quote a server's answer
        layout.addWidget(self.status)

        bar = QHBoxLayout()
        self.host = QComboBox()
        self.host.setMinimumWidth(180)
        self.host.addItem("All hosts", None)
        self.kind = QComboBox()
        for label, value in (("All checks", None), ("Uptime", "check"), ("Port scan", "scan"), ("Baseline", "baseline"),
                             ("Audit", "audit")):
            self.kind.addItem(label, value)
        self.dated = QCheckBox("Between")
        self.start, self.end = QDateEdit(QDate.currentDate().addDays(-7)), QDateEdit(QDate.currentDate())
        for edit in (self.start, self.end):
            edit.setCalendarPopup(True)
            edit.setDisplayFormat("yyyy-MM-dd")
            edit.setEnabled(False)
            edit.dateChanged.connect(self._first_page)
            self.dated.toggled.connect(edit.setEnabled)
        self.host.currentIndexChanged.connect(self._first_page)
        self.kind.currentIndexChanged.connect(self._first_page)
        self.dated.toggled.connect(self._first_page)
        for w in (self.host, self.kind, self.dated, self.start, self.end):
            bar.addWidget(w)
        bar.addStretch()
        self.newer, self.older, self.position = QPushButton("Newer"), QPushButton("Older"), QLabel("Page 1")
        self.newer.clicked.connect(lambda: self._turn(-1))
        self.older.clicked.connect(lambda: self._turn(1))
        for w in (self.position, self.newer, self.older):
            bar.addWidget(w)

        self.runs = Table([("at", "Time", local_time), ("host", "Host", None), ("kind", "Check", None),
                           ("state", "Result", None), ("latency_ms", "Latency", lambda v: "—" if v is None else f"{v} ms"),
                           ("detail", "Details", None)], stretch="detail")
        self.alerts = Table([("at", "Time", local_time), ("event", "Event", None), ("host", "Host", None),
                             ("kind", "Check", None), ("sent", "Webhook", None), ("detail", "Details", None)], stretch="detail")
        split = QSplitter(Qt.Orientation.Vertical)
        for title, table, extra in (("Run history", self.runs, bar), ("Alert log", self.alerts, None)):
            box = QWidget()
            inner = QVBoxLayout(box)
            inner.setContentsMargins(0, 0, 0, 0)
            inner.addWidget(self._heading(title))
            if extra:
                inner.addLayout(extra)
            inner.addWidget(table, 1)
            split.addWidget(box)
        split.setSizes([360, 180])
        layout.addWidget(split, 1)

    @staticmethod
    def _heading(text):
        label = QLabel(text)
        label.setObjectName("heading")
        return label

    def _first_page(self, *_):
        self.page = 0
        self.refresh()

    def _turn(self, step):
        self.page = max(0, self.page + step)
        self.refresh()

    def set_hosts(self, hosts):
        known = [self.host.itemData(i) for i in range(1, self.host.count())]
        if known == hosts:
            return
        chosen = self.host.currentData()
        self.host.blockSignals(True)
        while self.host.count() > 1:
            self.host.removeItem(1)
        for h in hosts:
            self.host.addItem(h, h)
        self.host.setCurrentIndex(max(0, self.host.findData(chosen)))
        self.host.blockSignals(False)
        if self.host.currentData() != chosen:
            self._first_page()

    def refresh(self):
        if self._loading:
            self._again = True
            return
        self._loading = True
        data, host, kind, offset = self.window_.data, self.host.currentData(), self.kind.currentData(), self.page * PAGE
        since = _utc(self.start.date()) if self.dated.isChecked() else None
        until = _utc(self.end.date().addDays(1)) if self.dated.isChecked() else None

        def load():
            with closing(db.connect(data)) as con:
                rows = db.history_rows(con, host, kind, PAGE + 1, since, until, offset)
                url, problem = service.webhook_config(con, data)
                return ([{**dict(r), "detail": r["data"]} for r in rows],
                        [{**dict(r), "sent": "sent" if r["delivered"] else "not sent"} for r in db.alert_rows(con)],
                        checks.mask_webhook_url(url) if url else "", problem)

        self.window_.jobs.run(load, self._show, self._failed)

    def _failed(self, message):
        self._loading = False
        self.window_.show_problem(message)

    def _show(self, loaded):
        rows, alerts, url, problem = loaded
        self._loading = False
        self.older.setEnabled(len(rows) > PAGE)
        self.newer.setEnabled(self.page > 0)
        self.position.setText(f"Page {self.page + 1}")
        self.runs.set_rows(rows[:PAGE])
        self.alerts.set_rows(alerts)
        self.current.setText(url or "not configured")
        self.test_button.setEnabled(bool(url))
        if problem:
            self.status.setText(f"Webhook not used: {problem}")
        if self._again:
            self._again = False
            self.refresh()

    def _change(self, value, text):
        def work():
            with closing(db.connect(self.window_.data)) as con:
                db.set_setting(con, "webhook_url", value)

        def done(_):
            self.url.clear()
            self.status.setText(text)
            self.refresh()

        self.window_.jobs.run(work, done, self.window_.show_problem)

    def save(self):
        try:
            clean = checks.validate_webhook_url(self.url.text())
        except ValueError as e:
            self.status.setText(str(e))
            return
        self._change(clean, "Webhook saved.")

    def clear(self):
        self._change(None, "Webhook cleared.")

    def test(self):
        self.test_button.setEnabled(False)
        self.status.setText("Sending test alert...")

        def done(result):
            sent, text = result
            self.status.setText(f"Test alert {'sent' if sent else 'failed'}: {text}")
            self.refresh()

        self.window_.jobs.run(lambda: service.send_test_alert(self.window_.data, self.window_.jobs.cancel), done,
                              self.window_.show_problem)
