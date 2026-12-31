"""Sortable, filterable table used by every tab."""
import html
from datetime import datetime

from PySide6.QtCore import QAbstractTableModel, QModelIndex, QSortFilterProxyModel, Qt
from PySide6.QtGui import QColor
from PySide6.QtWidgets import QAbstractItemView, QHeaderView, QTableView

SORT_ROLE = Qt.ItemDataRole.UserRole
COLORS = {
    "UP": "#2da44e", "OK": "#2da44e", "RECOVERY": "#2da44e",
    "DOWN": "#e5534b", "FAIL": "#e5534b", "ALERT": "#e5534b",
    "open": "#2da44e", "opened": "#c98a1b", "no longer open": "#e5534b", "banner changed": "#c98a1b",
    "CRITICAL": "#e5534b", "HIGH": "#e5534b", "MEDIUM": "#c98a1b", "LOW": "#4a90d9", "INFO": "#8b949e",
    "filtered": "#c98a1b", "ERROR": "#c98a1b", "DISABLED": "#8b949e", "PENDING": "#8b949e",
}


def local_time(iso):
    if not iso:
        return "—"
    try:
        return datetime.fromisoformat(iso).astimezone().strftime("%Y-%m-%d %H:%M:%S")
    except ValueError:
        return iso


class RowModel(QAbstractTableModel):
    """Rows are dictionaries. Columns are (key, title, formatter or None)."""

    def __init__(self, columns, parent=None):
        super().__init__(parent)
        self.columns, self.rows = columns, []

    def rowCount(self, parent=QModelIndex()):
        return 0 if parent.isValid() else len(self.rows)

    def columnCount(self, parent=QModelIndex()):
        return 0 if parent.isValid() else len(self.columns)

    def headerData(self, section, orientation, role=Qt.ItemDataRole.DisplayRole):
        if role == Qt.ItemDataRole.DisplayRole and orientation == Qt.Orientation.Horizontal:
            return self.columns[section][1]
        return None

    def data(self, index, role=Qt.ItemDataRole.DisplayRole):
        if not index.isValid():
            return None
        key, _, fmt = self.columns[index.column()]
        value = self.rows[index.row()].get(key)
        if role == Qt.ItemDataRole.DisplayRole:
            return fmt(value) if fmt else "—" if value is None else str(value)
        if role == SORT_ROLE:
            value = self.rows[index.row()].get(f"{key}_sort", value)
            return -1 if value is None else value
        if role == Qt.ItemDataRole.ToolTipRole:
            # Escaped, because Qt would render markup that a scanned server put in its banner.
            text = self.rows[index.row()].get("detail") or self.rows[index.row()].get("banner")
            return html.escape(str(text)) if text else None
        if role == Qt.ItemDataRole.ForegroundRole and key in ("state", "event", "change", "severity"):
            return QColor(COLORS.get(value, "#8b949e"))
        return None

    def set_rows(self, rows):
        """Replace the rows. Same-length updates keep selection and scroll position."""
        if len(rows) == len(self.rows):
            self.rows = rows
            if rows:
                self.dataChanged.emit(self.index(0, 0), self.index(len(rows) - 1, len(self.columns) - 1))
        else:
            self.beginResetModel()
            self.rows = rows
            self.endResetModel()


class OpenFilterProxy(QSortFilterProxyModel):
    """Can hide closed ports."""

    hide_closed = False

    def filterAcceptsRow(self, row, parent):
        if self.hide_closed and self.sourceModel().rows[row].get("state") == "closed":
            return False
        return super().filterAcceptsRow(row, parent)


class Table(QTableView):
    def __init__(self, columns, stretch=None, sort=True, parent=None):
        super().__init__(parent)
        self.source = RowModel(columns, self)
        self.proxy = OpenFilterProxy(self)
        self.proxy.setSourceModel(self.source)
        self.proxy.setSortRole(SORT_ROLE)
        self.proxy.setFilterCaseSensitivity(Qt.CaseSensitivity.CaseInsensitive)
        self.proxy.setFilterKeyColumn(-1)
        self.setModel(self.proxy)
        self.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.setAlternatingRowColors(True)
        self.setShowGrid(False)
        self.setWordWrap(False)
        self.verticalHeader().hide()
        self.verticalHeader().setDefaultSectionSize(30)
        self.horizontalHeader().setHighlightSections(False)
        self.horizontalHeader().setDefaultAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter)
        if sort:
            self.setSortingEnabled(True)
            self.sortByColumn(-1, Qt.SortOrder.AscendingOrder)
        for i, (key, _, _) in enumerate(columns):
            if key == stretch:
                self.horizontalHeader().setSectionResizeMode(i, QHeaderView.ResizeMode.Stretch)
        self._sized = False

    def set_rows(self, rows):
        selected = self.current()
        before = self.source.rowCount()
        self.source.set_rows(rows)
        if rows and not self._sized:
            self._sized = True
            self.resizeColumnsToContents()
            for i in range(self.source.columnCount()):
                self.setColumnWidth(i, self.columnWidth(i) + 18)
        if selected and before != len(rows) and "host" in selected:
            for i, row in enumerate(rows):
                if row.get("host") == selected["host"] and row.get("id") == selected.get("id"):
                    self.selectRow(self.proxy.mapFromSource(self.source.index(i, 0)).row())
                    break

    def current(self):
        picked = self.selectionModel().selectedRows()
        return self.source.rows[self.proxy.mapToSource(picked[0]).row()] if picked else None
