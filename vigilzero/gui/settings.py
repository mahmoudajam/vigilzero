"""Settings & Scope tab."""
from contextlib import closing

from PySide6.QtCore import QUrl
from PySide6.QtGui import QDesktopServices, QFontDatabase
from PySide6.QtWidgets import (
    QApplication, QComboBox, QFormLayout, QGroupBox, QHBoxLayout, QLabel, QPlainTextEdit, QPushButton, QSpinBox, QVBoxLayout,
    QWidget,
)

from .. import db, scope, service, sniffer
from . import theme


class SettingsTab(QWidget):
    def __init__(self, window):
        super().__init__()
        self.window_ = window
        layout = QHBoxLayout(self)
        layout.setContentsMargins(16, 16, 16, 12)
        layout.setSpacing(16)

        general = QGroupBox("General")
        form = QFormLayout(general)
        self.interval = self._spin(service.MIN_INTERVAL, service.MAX_INTERVAL, " s")
        self.workers = self._spin(1, 128, "")
        self.retention = self._spin(0, 3650, " days")
        self.retention.setSpecialValueText("Keep everything")
        self.scheme = QComboBox()
        for label, value in (("Follow Windows", "system"), ("Dark", "dark"), ("Light", "light")):
            self.scheme.addItem(label, value)
        form.addRow("Check every", self.interval)
        form.addRow("Port scan workers", self.workers)
        form.addRow("Keep history", self.retention)
        form.addRow("Theme", self.scheme)
        self.save_button = QPushButton("Save settings")
        self.save_button.clicked.connect(self.save)
        form.addRow(self.save_button)
        self.saved = QLabel()
        self.saved.setObjectName("hint")
        form.addRow(self.saved)
        folder = QLabel(str(window.data))
        folder.setWordWrap(True)
        form.addRow("Data folder", folder)
        open_folder = QPushButton("Open data folder")
        open_folder.clicked.connect(lambda: QDesktopServices.openUrl(QUrl.fromLocalFile(str(window.data))))
        form.addRow(open_folder)
        form.addRow("Npcap", QLabel("installed" if sniffer.npcap_path() else "not installed"))
        layout.addWidget(general, 2)

        box = QGroupBox("Authorized scope (allow.txt)")
        inner = QVBoxLayout(box)
        hint = QLabel("This PC and private networks are always allowed. Add one public IP, CIDR range or host name per "
                      "line, only for systems you are authorized to test. # starts a comment.")
        hint.setWordWrap(True)
        hint.setObjectName("hint")
        self.editor = QPlainTextEdit()
        self.editor.setFont(QFontDatabase.systemFont(QFontDatabase.SystemFont.FixedFont))
        self.editor.setPlaceholderText("203.0.113.10/32   # my server\nstatus.example.com")
        self.editor.setEnabled(False)
        self.report = QLabel()
        self.report.setWordWrap(True)
        buttons = QHBoxLayout()
        validate, self.save_scope_button = QPushButton("Validate"), QPushButton("Save scope")
        validate.clicked.connect(self.validate)
        self.save_scope_button.clicked.connect(self.save_scope)
        self.save_scope_button.setEnabled(False)
        buttons.addStretch()
        buttons.addWidget(validate)
        buttons.addWidget(self.save_scope_button)
        for w in (hint, self.editor, self.report):
            inner.addWidget(w)
        inner.addLayout(buttons)
        layout.addWidget(box, 3)
        window.jobs.run(self._load, self._loaded, window.show_problem)

    @staticmethod
    def _spin(low, high, suffix):
        spin = QSpinBox()
        spin.setRange(low, high)
        spin.setSuffix(suffix)
        return spin

    def _load(self):
        path = self.window_.data / "allow.txt"
        with closing(db.connect(self.window_.data)) as con:
            return (db.get_int(con, "interval", service.DEFAULT_INTERVAL), db.get_int(con, "workers", service.DEFAULT_WORKERS),
                    db.get_int(con, "retention_days", 0), db.get_setting(con, "theme", "system"),
                    path.read_text("utf-8-sig", errors="replace") if path.exists() else "")

    def _loaded(self, values):
        interval, workers, retention, scheme, allow = values
        self.interval.setValue(interval)
        self.workers.setValue(workers)
        self.retention.setValue(retention)
        self.scheme.setCurrentIndex(max(0, self.scheme.findData(scheme)))
        theme.apply(QApplication.instance(), scheme)
        self.editor.setPlainText(allow)
        self.editor.setEnabled(True)
        self.save_scope_button.setEnabled(True)
        if allow.strip():
            self.validate()

    def save(self):
        values = {"interval": self.interval.value(), "workers": self.workers.value(),
                  "retention_days": self.retention.value(), "theme": self.scheme.currentData()}

        def work():
            with closing(db.connect(self.window_.data)) as con:
                for key, value in values.items():
                    db.set_setting(con, key, value)

        def done(_):
            theme.apply(QApplication.instance(), values["theme"])
            self.saved.setText("Settings saved.")

        self.window_.jobs.run(work, done, self.window_.show_problem)

    def validate(self):
        entries, problems = scope.check_allow_text(self.editor.toPlainText())
        lines = [f"Line {n}: {message}" for n, message in problems]
        theme.set_look(self.report, "warning" if problems else "hint")
        self.report.setText("\n".join([f"{len(entries)} valid, {len(problems)} skipped.", *lines[:8]]))
        return problems

    def save_scope(self):
        text = self.editor.toPlainText()
        problems = self.validate()
        path = self.window_.data / "allow.txt"

        def work():
            partial = path.with_name("allow.txt.tmp")
            partial.write_text(text, "utf-8")
            partial.replace(path)

        def done(_):
            note = "Scope saved. Lines with problems are ignored." if problems else "Scope saved."
            self.report.setText(f"{note}\n{self.report.text()}")

        self.window_.jobs.run(work, done, self.window_.show_problem)
