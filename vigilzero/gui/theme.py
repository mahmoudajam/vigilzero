"""Look and feel. Qt's own Windows style does the work; this adds spacing and card styling."""
from PySide6.QtCore import Qt

SCHEMES = {"system": Qt.ColorScheme.Unknown, "dark": Qt.ColorScheme.Dark, "light": Qt.ColorScheme.Light}

STYLE = """
QTabWidget::pane { border: 0; }
QTabBar::tab { padding: 10px 16px; border: 0; border-bottom: 2px solid transparent; background: transparent; }
QTabBar::tab:hover { border-bottom-color: palette(mid); }
QTabBar::tab:selected { border-bottom-color: palette(highlight); }
QFrame#card { border: 1px solid palette(mid); border-radius: 8px; }
QLabel#cardValue { font-size: 24px; font-weight: 600; }
QLabel#cardTitle, QLabel#hint { color: palette(placeholder-text); }
QLabel#heading { font-size: 15px; font-weight: 600; }
QLabel#warning { color: #c98a1b; }
QTableView { border: 1px solid palette(mid); border-radius: 6px; }
QStatusBar QLabel { padding: 0 8px; }
"""


def set_look(widget, name):
    """Give a widget another style name and redraw it with that style."""
    widget.setObjectName(name)
    widget.style().unpolish(widget)
    widget.style().polish(widget)


def apply(app, scheme="system"):
    app.styleHints().setColorScheme(SCHEMES.get(scheme, SCHEMES["system"]))
    app.setStyleSheet(STYLE)
