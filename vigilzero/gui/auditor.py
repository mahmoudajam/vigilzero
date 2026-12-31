"""Web Auditor tab."""
from contextlib import closing
from pathlib import Path

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QComboBox, QFileDialog, QFrame, QHBoxLayout, QLabel, QLineEdit, QMenu, QPlainTextEdit, QProgressBar, QPushButton,
    QSplitter, QVBoxLayout, QWidget,
)

from .. import auditor, db, service
from .models import COLORS, Table, local_time

COLUMNS = [("severity", "Severity", None), ("title", "Finding", None), ("evidence", "Evidence", lambda v: v or "—")]
GRADE_COLORS = {"A": "UP", "B": "UP", "C": "MEDIUM", "D": "MEDIUM", "F": "CRITICAL"}
FORMATS = (("JSON", "json"), ("CSV", "csv"), ("Markdown", "md"))


class AuditorTab(QWidget):
    def __init__(self, window):
        super().__init__()
        self.window_ = window
        self.cancel = None
        self.report = None
        layout = QVBoxLayout(self)
        layout.setContentsMargins(16, 16, 16, 12)
        layout.setSpacing(10)

        bar = QHBoxLayout()
        self.url = QLineEdit()
        self.url.setPlaceholderText("https://192.168.1.1/ or https://server.local:8443/login")
        self.url.returnPressed.connect(self.start)
        self.audit_button, self.stop_button, self.export_button = QPushButton("Audit"), QPushButton("Stop"), QPushButton("Export")
        self.audit_button.clicked.connect(self.start)
        self.stop_button.clicked.connect(self.stop)
        menu = QMenu(self)
        for label, kind in FORMATS:
            menu.addAction(label).triggered.connect(lambda _=False, k=kind: self.export(k))
        self.export_button.setMenu(menu)
        self.previous = QComboBox()
        self.previous.setMinimumWidth(260)
        self.previous.activated.connect(self._open_previous)
        bar.addWidget(self.url, 1)
        for w in (self.audit_button, self.stop_button, self.previous, self.export_button):
            bar.addWidget(w)
        layout.addLayout(bar)

        line = QHBoxLayout()
        self.status = self._text("Enter an address you are authorized to test. Only normal page requests are sent.")
        self.progress = QProgressBar()
        self.progress.setRange(0, 0)
        self.progress.setMaximumWidth(200)
        self.progress.hide()
        line.addWidget(self.status, 1)
        line.addWidget(self.progress)
        layout.addLayout(line)

        card = QFrame()
        card.setObjectName("card")
        summary = QHBoxLayout(card)
        self.grade = self._text("—", "cardValue")
        self.grade.setMinimumWidth(110)
        details = QVBoxLayout()
        self.page, self.counts, self.tls = self._text("No audit yet", "heading"), self._text(""), self._text("")
        for label in (self.page, self.counts, self.tls):
            label.setWordWrap(True)
            details.addWidget(label)
        summary.addWidget(self.grade)
        summary.addLayout(details, 1)
        layout.addWidget(card)

        self.table = Table(COLUMNS, stretch="evidence")
        self.table.selectionModel().selectionChanged.connect(self._show_detail)
        self.detail = QPlainTextEdit()
        self.detail.setReadOnly(True)
        self.detail.setPlaceholderText("Select a finding to see its evidence and how to fix it.")
        split = QSplitter(Qt.Orientation.Vertical)
        split.addWidget(self.table)
        split.addWidget(self.detail)
        split.setSizes([360, 140])
        layout.addWidget(split, 1)
        self._sync()
        self._load_previous()

    @staticmethod
    def _text(text, name="hint"):
        label = QLabel(text)
        label.setObjectName(name)
        label.setTextFormat(Qt.TextFormat.PlainText)
        return label

    def _sync(self):
        busy = self.cancel is not None
        self.audit_button.setEnabled(not busy)
        self.url.setEnabled(not busy)
        self.previous.setEnabled(not busy and self.previous.count() > 1)
        self.stop_button.setEnabled(busy and not self.cancel.is_set())
        self.export_button.setEnabled(not busy and self.report is not None)
        self.progress.setVisible(busy)

    # --- stored audits ---
    def _load_previous(self):
        def load():
            with closing(db.connect(self.window_.data)) as con:
                return [dict(r) for r in db.audit_rows(con)]

        self.window_.jobs.run(load, self._show_previous, self.window_.show_problem)

    def _show_previous(self, rows):
        self.previous.clear()
        self.previous.addItem("Previous audits", None)
        for r in rows:
            self.previous.addItem(f"{r['grade']}  {r['url'][:60]}  {local_time(r['at'])}", r["id"])
        self._sync()

    def _open_previous(self, index):
        number = self.previous.itemData(index)
        if number is None:
            return

        def load():
            with closing(db.connect(self.window_.data)) as con:
                return db.load_audit(con, number)

        def done(report):
            if report and self.cancel is None:
                self.show_report(report)
                self.status.setText(f"Audit of {local_time(report['at'])}")

        self.window_.jobs.run(load, done, self.window_.show_problem)

    # --- running ---
    def start(self):
        url = self.url.text().strip()
        try:
            if not url:
                raise ValueError("Enter an address, for example https://192.168.1.1/")
            auditor.parse_url(url)
        except ValueError as e:
            self.status.setText(str(e))
            return
        data, cancel = self.window_.data, self.window_.jobs.new_cancel()
        self.cancel = cancel
        self.status.setText("Auditing...")
        self._sync()

        def done(report):
            self._end("Audit finished.")
            self.show_report(report)
            self._load_previous()

        self.window_.jobs.run(lambda: service.audit_url(data, url, cancel), done, lambda text: self._end(f"Audit failed: {text}"),
                              lambda _: self._end("Audit stopped. Nothing was saved."))

    def _end(self, message):
        self.cancel = None
        self.status.setText(message)
        self._sync()

    def stop(self):
        if self.cancel is not None:
            self.cancel.set()
            self.status.setText("Stopping...")
            self._sync()

    # --- report ---
    def show_report(self, report):
        self.report = report
        self.grade.setText(f"{report['grade']}  {report['score']}")
        self.grade.setStyleSheet(f"color: {COLORS[GRADE_COLORS[report['grade']]]}")
        hops = len(report["redirects"])
        self.page.setText(report["final_url"] + (f"  (after {hops} redirect{'' if hops == 1 else 's'})" if hops else ""))
        found = auditor.counts(report)
        self.counts.setText("   ".join(f"{n} {s.lower()}" for s, n in found.items()) or "Nothing found")
        self.tls.setText(auditor.tls_line(report["tls"]))
        self.table.clearSelection()
        self.table.set_rows([{**f, "severity_sort": auditor.SEVERITIES.index(f["severity"])} for f in report["findings"]])
        self.detail.clear()
        if report["findings"]:
            self.table.selectRow(0)
        self._sync()

    def _show_detail(self, *_):
        f = self.table.current()
        if f:
            self.detail.setPlainText(f"{f['severity']}: {f['title']}\n\nEvidence\n{f['evidence'] or '-'}\n\n"
                                     f"What to do\n{f['remediation']}")

    def export(self, kind):
        if self.report is None:
            return
        host = self.report["host"].replace(":", "-")
        name = f"vigilzero-{host}-{self.report['at'][:10]}.{kind}"
        path, _ = QFileDialog.getSaveFileName(self, "vigilzero - export audit", str(Path.home() / name), f"*.{kind}")
        if not path:
            return
        text = auditor.export(self.report, kind)
        # Excel only reads CSV as UTF-8 if the file starts with a byte order mark.
        encoding = "utf-8-sig" if kind == "csv" else "utf-8"
        self.window_.jobs.run(lambda: Path(path).write_text(text, encoding, newline=""),
                              lambda _: self.status.setText(f"Saved to {path}"),
                              lambda e: self.status.setText(f"Could not save: {e}"))
