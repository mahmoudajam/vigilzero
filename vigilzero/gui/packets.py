"""Packet Monitor tab: live capture through Npcap, or a connection list without it."""
import time
from collections import deque
from datetime import datetime
from pathlib import Path

from PySide6.QtCore import QAbstractTableModel, QModelIndex, Qt, QTimer
from PySide6.QtGui import QColor, QFontDatabase
from PySide6.QtWidgets import (
    QAbstractItemView, QComboBox, QFileDialog, QHBoxLayout, QHeaderView, QLabel, QLineEdit, QPlainTextEdit, QPushButton,
    QSplitter, QStackedWidget, QTableView, QVBoxLayout, QWidget,
)

from .. import scope, sniffer
from . import theme
from .models import Table

FLUSH_MS = 200  # at most 5 table updates per second
POLL_SECONDS = 2.0  # connection list
COLUMNS = ("No.", "Time", "Source", "Destination", "Protocol", "Length", "Info")
WIDTHS = (70, 110, 210, 210, 80, 70)
CONNECTION_COLUMNS = [("protocol", "Protocol", None), ("local", "Local address", None), ("remote", "Remote address", None),
                      ("status", "State", None), ("pid", "PID", None), ("process", "Process", None)]


def endpoint(address, port):
    if not address:
        return "—"
    if port is None:
        return address
    return f"[{address}]:{port}" if ":" in address else f"{address}:{port}"


class PacketModel(QAbstractTableModel):
    """Packets in the order they arrived. New ones are added and old ones dropped without a reset."""

    def __init__(self, parent=None):
        super().__init__(parent)
        self.rows = []

    def rowCount(self, parent=QModelIndex()):
        return 0 if parent.isValid() else len(self.rows)

    def columnCount(self, parent=QModelIndex()):
        return 0 if parent.isValid() else len(COLUMNS)

    def headerData(self, section, orientation, role=Qt.ItemDataRole.DisplayRole):
        if role == Qt.ItemDataRole.DisplayRole and orientation == Qt.Orientation.Horizontal:
            return COLUMNS[section]
        return None

    def data(self, index, role=Qt.ItemDataRole.DisplayRole):
        if not index.isValid():
            return None
        p, column = self.rows[index.row()], index.column()
        if role == Qt.ItemDataRole.DisplayRole:
            if column == 0:
                return str(p.number)
            if column == 1:
                return datetime.fromtimestamp(p.at).strftime("%H:%M:%S.%f")[:-3]
            if column == 2:
                return endpoint(p.src, p.sport)
            if column == 3:
                return endpoint(p.dst, p.dport)
            return (p.protocol, str(p.length), p.info)[column - 4]
        if role == Qt.ItemDataRole.ForegroundRole and p.hidden:
            return QColor("#8b949e")
        return None

    def append(self, packets):
        if packets:
            self.beginInsertRows(QModelIndex(), len(self.rows), len(self.rows) + len(packets) - 1)
            self.rows.extend(packets)
            self.endInsertRows()

    def drop_before(self, number):
        count = next((i for i, p in enumerate(self.rows) if p.number >= number), len(self.rows))
        if count:
            self.beginRemoveRows(QModelIndex(), 0, count - 1)
            del self.rows[:count]
            self.endRemoveRows()

    def replace(self, packets):
        self.beginResetModel()
        self.rows = packets
        self.endResetModel()


class PacketTable(QTableView):
    def __init__(self, model):
        super().__init__()
        self.setModel(model)
        self.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.setAlternatingRowColors(True)
        self.setShowGrid(False)
        self.setWordWrap(False)
        self.verticalHeader().hide()
        self.verticalHeader().setDefaultSectionSize(26)
        header = self.horizontalHeader()
        header.setHighlightSections(False)
        header.setDefaultAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter)
        header.setSectionResizeMode(len(COLUMNS) - 1, QHeaderView.ResizeMode.Stretch)
        for i, width in enumerate(WIDTHS):
            self.setColumnWidth(i, width)

    def current(self):
        picked = self.selectionModel().selectedRows()
        return self.model().rows[picked[0].row()] if picked else None


class PacketsTab(QWidget):
    def __init__(self, window):
        super().__init__()
        self.window_ = window
        self.possible = None  # None until the interfaces are known
        self.capture = None
        self.polling = self._loading = self._stopping = False
        self._next_poll = 0.0
        self._names = {}
        self._found = []  # connections of the last poll
        self.packets = deque(maxlen=sniffer.MAX_PACKETS)
        self.test = sniffer.make_filter()
        layout = QVBoxLayout(self)
        layout.setContentsMargins(16, 16, 16, 12)
        layout.setSpacing(10)

        self.interface = QComboBox()
        self.interface.setMinimumWidth(240)
        self.interface.setAccessibleName("Interface")
        self.interface.activated.connect(lambda _: self._show_connections())
        self.start_button, self.stop_button, self.pause_button = QPushButton("Start"), QPushButton("Stop"), QPushButton("Pause")
        self.clear_button, self.export_button = QPushButton("Clear"), QPushButton("Export PCAP")
        self.rescan_button = QPushButton("Refresh interfaces")
        self.pause_button.setToolTip("Packets that arrive while paused are not recorded.")
        self.export_button.setToolTip("Saves the packets that match the filter.")
        for button, action in ((self.start_button, self.start), (self.stop_button, self.stop),
                               (self.pause_button, self.toggle_pause), (self.clear_button, self.clear),
                               (self.export_button, self.export), (self.rescan_button, self.load_interfaces)):
            button.clicked.connect(lambda _=False, a=action: a())
        bar = QHBoxLayout()
        bar.addWidget(self.interface, 1)
        for w in (self.rescan_button, self.start_button, self.stop_button, self.pause_button, self.clear_button,
                  self.export_button):
            bar.addWidget(w)
        layout.addLayout(bar)

        self.protocol = QComboBox()
        self.protocol.addItems(sniffer.PROTOCOLS)
        self.protocol.setAccessibleName("Protocol")
        self.address, self.port, self.search = QLineEdit(), QLineEdit(), QLineEdit()
        self.port.setMaximumWidth(90)
        filters = QHBoxLayout()
        filters.addWidget(self.protocol)
        for field, hint, stretch in ((self.address, "IP address or subnet", 2), (self.port, "Port", 0),
                                     (self.search, "Search in packets", 3)):
            field.setPlaceholderText(hint)
            field.setAccessibleName(hint)
            field.setClearButtonEnabled(True)
            field.textChanged.connect(lambda _: self._filter_timer.start())
            filters.addWidget(field, stretch)
        self.protocol.currentIndexChanged.connect(lambda _: self._filter_timer.start())
        layout.addLayout(filters)

        line = QHBoxLayout()
        self.badge, self.status = QLabel(), QLabel("Looking for interfaces...")
        self.status.setObjectName("hint")
        for label in (self.badge, self.status):
            label.setTextFormat(Qt.TextFormat.PlainText)
        line.addWidget(self.badge)
        line.addWidget(self.status, 1)
        layout.addLayout(line)

        self.model = PacketModel(self)
        self.table = PacketTable(self.model)
        self.table.selectionModel().selectionChanged.connect(self._show_detail)
        self.layers, self.hex = QPlainTextEdit(), QPlainTextEdit()
        for pane, hint in ((self.layers, "Select a packet to see its layers."), (self.hex, "Bytes of the selected packet")):
            pane.setReadOnly(True)
            pane.setPlaceholderText(hint)
            pane.setLineWrapMode(QPlainTextEdit.LineWrapMode.NoWrap)
            pane.setFont(QFontDatabase.systemFont(QFontDatabase.SystemFont.FixedFont))
        detail = QSplitter(Qt.Orientation.Horizontal)
        detail.addWidget(self.layers)
        detail.addWidget(self.hex)
        detail.setSizes([480, 620])
        split = QSplitter(Qt.Orientation.Vertical)
        split.addWidget(self.table)
        split.addWidget(detail)
        split.setSizes([360, 200])
        self.connections = Table(CONNECTION_COLUMNS, stretch="process")
        self.views = QStackedWidget()
        self.views.addWidget(split)
        self.views.addWidget(self.connections)
        layout.addWidget(self.views, 1)

        self._filter_timer = QTimer(self, singleShot=True, interval=250)
        self._filter_timer.timeout.connect(self.apply_filter)
        self._flush_timer = QTimer(self, interval=FLUSH_MS)
        self._flush_timer.timeout.connect(self._tick)
        self._sync()
        self.load_interfaces()

    @property
    def active(self):
        return self.capture is not None or self.polling

    def _sync(self):
        ready = self.possible is not None and not self._loading
        self.start_button.setEnabled(ready and not self.active and self.interface.count() > 0)
        self.stop_button.setEnabled(self.active and not self._stopping)
        self.pause_button.setEnabled(self.capture is not None and not self._stopping)
        self.pause_button.setText("Resume" if self.capture and self.capture.paused.is_set() else "Pause")
        self.pause_button.setVisible(self.possible is not False)
        self.clear_button.setEnabled(bool(self.packets or self._found))
        self.export_button.setEnabled(bool(self.model.rows))
        self.interface.setEnabled(ready and (self.possible is False or not self.active))
        self.rescan_button.setEnabled(ready and not self.active)
        state = "checking" if self.possible is None else "Npcap ready" if self.possible else "connection monitor"
        self.window_.capture_label.setText(f"Capture: {state}{', running' if self.active else ''}")

    # --- interfaces ---
    def load_interfaces(self):
        self._loading = True
        self._sync()

        def failed(message):
            self._loading = False
            self.status.setText(f"Could not list the interfaces: {message}")
            self._sync()

        self.window_.jobs.run(sniffer.interfaces, self.show_interfaces, failed)

    def show_interfaces(self, result):
        self.possible, reason, found = result
        self._loading = False
        self.interface.clear()
        if not self.possible:
            self.interface.addItem("All interfaces", None)
        for i in found:
            address = (i["ipv4"] or i["ipv6"] or ["no address"])[0]
            self.interface.addItem(f"{i['name']} ({address if i['up'] else 'not connected'})", i)
            known = "\n".join(i["ipv4"] + i["ipv6"])
            self.interface.setItemData(self.interface.count() - 1, known or None, Qt.ItemDataRole.ToolTipRole)
        self.badge.setText(sniffer.BADGE_LIVE if self.possible else sniffer.BADGE_FALLBACK)
        theme.set_look(self.badge, "heading" if self.possible else "warning")
        self.views.setCurrentIndex(0 if self.possible else 1)
        self.search.setPlaceholderText("Search in packets" if self.possible else "Search process, PID or state")
        self.status.setText("Choose an interface and press Start." if self.possible else f"{reason}. Press Start.")
        self._sync()

    # --- running ---
    def start(self):
        if self.active or not self.start_button.isEnabled():
            return
        if self._filter_timer.isActive() and not self.apply_filter():  # typed just now
            return
        if self.possible:
            try:
                allow, _ = scope.load_allow(self.window_.data)
            except OSError as e:
                self.status.setText(f"Could not read allow.txt: {e}")
                return
            self.clear()
            self.capture = sniffer.Capture(self.interface.currentData()["id"], allow)
            self.capture.start()
        else:
            self.polling, self._next_poll = True, 0.0
        self.status.setText("Starting...")
        self._flush_timer.start()
        self._sync()

    def stop(self):
        if self.capture is not None:
            self._stopping = True
            self.capture.request_stop()  # _tick notices when the thread has ended
            self.status.setText("Stopping...")
        elif self.polling:
            self.polling = False
            self._flush_timer.stop()
            self.status.setText(f"Stopped. {len(self._found):,} connections in the last list.")
        self._sync()

    def toggle_pause(self):
        if self.capture is not None:
            paused = self.capture.paused
            paused.clear() if paused.is_set() else paused.set()
            self._sync()

    def request_stop(self):
        self._flush_timer.stop()
        self._filter_timer.stop()
        self.polling = False
        if self.capture is not None:
            self.capture.request_stop()

    def close_capture(self):
        if self.capture is not None:
            self.capture.stop()

    def _tick(self):
        if self.polling:
            self._poll()
        if self.capture is None:
            return
        ended = not self.capture.running  # read before the last drain, so nothing is missed
        self.add_packets(self.capture.drain())
        seen, dropped = self.capture.seen, self.capture.dropped
        text = f"{seen:,} captured, {len(self.packets):,} kept, {len(self.model.rows):,} shown"
        if dropped:
            text += f", {dropped:,} missed by Npcap"
        if ended:
            error, self.capture, self._stopping = self.capture.error, None, False
            self._flush_timer.stop()
            text = f"Capture failed: {error}" if error else f"Stopped. {text}"
        elif self.capture.paused.is_set():
            text = f"Paused. {text}"
        if not self._stopping:
            self.status.setText(text)
        self._sync()

    def add_packets(self, new):
        if not new:
            return
        bar = self.table.verticalScrollBar()
        following = bar.value() >= bar.maximum()
        self.packets.extend(new)
        oldest = self.packets[0].number
        self.model.append([p for p in new if p.number >= oldest and self.test(p)])
        self.model.drop_before(oldest)
        if following:
            self.table.scrollToBottom()

    # --- connection list ---
    def _poll(self):
        if self._loading or time.monotonic() < self._next_poll:
            return
        self._loading = True

        def done(found):
            self._loading, self._next_poll = False, time.monotonic() + POLL_SECONDS
            if self.polling:
                self._found = found
                self._show_connections()
            self._sync()

        def failed(message):
            self._loading, self._next_poll = False, time.monotonic() + POLL_SECONDS
            self.status.setText(f"Could not list the connections: {message}")

        self.window_.jobs.run(lambda: sniffer.connections(self._names), done, failed)

    def _show_connections(self):
        if self.possible is not False:
            return
        chosen = self.interface.currentData()
        local = {*chosen["ipv4"], *chosen["ipv6"], "0.0.0.0", "::"} if chosen else None
        rows = [
            {"protocol": c.app or c.transport, "local": endpoint(c.src, c.sport), "remote": endpoint(c.dst, c.dport),
             "status": c.state or None, "status_sort": c.state, "state": c.state, "pid": c.pid, "process": c.process or None,
             "process_sort": c.process.lower(), "sport": c.sport}
            for c in self._found if self.test(c) and (local is None or c.src.partition("%")[0] in local)
        ]
        self.connections.set_rows(rows)
        if self.polling:
            self.status.setText(f"{len(self._found):,} connections, {len(rows):,} shown")

    # --- filter, details, export ---
    def apply_filter(self):
        """Apply the filter fields now. Returns False if they are not usable."""
        self._filter_timer.stop()
        try:
            self.test = sniffer.make_filter(self.protocol.currentText(), self.address.text(), self.port.text(),
                                            self.search.text())
        except ValueError as e:
            self.status.setText(f"Filter not applied: {e}")
            return False
        selected = self.table.current()
        self.model.replace([p for p in self.packets if self.test(p)])
        if selected in self.model.rows:
            self.table.selectRow(self.model.rows.index(selected))
        if not self.active:
            self.status.setText(f"{len(self.model.rows):,} of {len(self.packets):,} packets shown" if self.possible else "")
        self._show_connections()
        self._sync()
        return True

    def _show_detail(self, *_):
        p = self.table.current()
        if p is None:
            self.layers.clear()
            self.hex.clear()
            return
        lines = []
        for title, fields in sniffer.describe(p):
            lines += [title, *(f"    {name}: {value}" for name, value in fields)]
        if len(p.raw) < p.length and not p.hidden:
            lines.append(f"Only {len(p.raw)} of {p.length} bytes were kept.")
        self.layers.setPlainText("\n".join(lines))
        self.hex.setPlainText(sniffer.hexdump(p.raw))

    def clear(self):
        self.packets.clear()
        self.model.replace([])
        self._found = []
        self.connections.set_rows([])
        self._show_detail()
        self._sync()

    def export(self):
        packets = list(self.model.rows)
        if not packets:
            return
        name = f"vigilzero-{datetime.now():%Y-%m-%d-%H%M%S}.pcap"
        path, _ = QFileDialog.getSaveFileName(self, "vigilzero - export packets", str(Path.home() / name), "*.pcap")
        if path:
            self.window_.jobs.run(lambda: sniffer.write_pcap(path, packets),
                                  lambda _: self.status.setText(f"Saved {len(packets):,} packets to {path}"),
                                  lambda e: self.status.setText(f"Could not save: {e}"))
