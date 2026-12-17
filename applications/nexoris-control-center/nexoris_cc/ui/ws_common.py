"""Building blocks shared by the workspace tabs."""

from __future__ import annotations

from typing import Any, Callable

from PySide6.QtCore import Qt
from PySide6.QtGui import QColor
from PySide6.QtWidgets import (
    QAbstractItemView, QHeaderView, QLabel, QMessageBox, QPlainTextEdit, QTableWidget, QTableWidgetItem, QWidget,
)

from nexoris_cc.db import Database
from nexoris_cc.ui.theme import SEVERITY_COLORS, TOKENS
from nexoris_cc.ui.widgets import run_async


def make_table(headers: list[str], stretch: int | None = None) -> QTableWidget:
    t = QTableWidget(0, len(headers))
    t.setHorizontalHeaderLabels(headers)
    t.verticalHeader().setVisible(False)
    t.setEditTriggers(QAbstractItemView.NoEditTriggers)
    t.setSelectionBehavior(QAbstractItemView.SelectRows)
    t.setSelectionMode(QAbstractItemView.SingleSelection)
    t.setWordWrap(False)
    h = t.horizontalHeader()
    h.setSectionResizeMode(QHeaderView.ResizeToContents)
    if stretch is None:
        h.setStretchLastSection(True)
    else:
        h.setSectionResizeMode(stretch, QHeaderView.Stretch)
    return t


def fill_table(table: QTableWidget, rows: list[list[Any]], ids: list[Any] | None = None,
               colors: dict[int, Callable[[Any], str | None]] | None = None) -> None:
    """Fill a table; ``ids`` are stored as UserRole data on column 0; ``colors`` maps column → value → colour."""
    table.setSortingEnabled(False)
    table.setRowCount(len(rows))
    for r, row in enumerate(rows):
        for c, value in enumerate(row):
            item = QTableWidgetItem("" if value is None else str(value))
            if c == 0 and ids is not None:
                item.setData(Qt.UserRole, ids[r])
            if colors and c in colors:
                color = colors[c](value)
                if color:
                    item.setForeground(QColor(color))
            table.setItem(r, c, item)


def selected_id(table: QTableWidget) -> Any:
    rows = table.selectionModel().selectedRows() if table.selectionModel() else []
    if not rows:
        return None
    item = table.item(rows[0].row(), 0)
    return item.data(Qt.UserRole) if item else None


def severity_color(value: Any) -> str | None:
    return SEVERITY_COLORS.get(str(value).lower())


def muted(text: str) -> QLabel:
    label = QLabel(text)
    label.setObjectName("Muted")
    label.setWordWrap(True)
    return label


def console() -> QPlainTextEdit:
    c = QPlainTextEdit()
    c.setObjectName("Console")
    c.setReadOnly(True)
    c.setMaximumBlockCount(5000)
    return c


def error(parent: QWidget, title: str, message: str) -> None:
    QMessageBox.warning(parent, title, message)


def html_status(ok: bool | None, text: str) -> str:
    color = TOKENS["muted"] if ok is None else (TOKENS["ok"] if ok else TOKENS["bad"])
    return f"<span style='color:{color}; font-weight:600'>{text}</span>"


class ProjectTab(QWidget):
    """A tab bound to the project selected in the workspace."""

    title = ""

    def __init__(self, db: Database, parent: QWidget | None = None):
        super().__init__(parent)
        self.db = db
        self.project_id: int | None = None

    def set_project(self, project_id: int | None) -> None:
        self.project_id = project_id
        self.setEnabled(project_id is not None)
        self.refresh()

    def refresh(self) -> None:  # pragma: no cover - overridden
        pass

    def in_background(self, fn: Callable[[Database], Any], on_done: Callable[[Any], None],
                      on_error: Callable[[str], None] | None = None):
        """Run ``fn`` on a worker thread with its own database connection (sqlite objects are per thread)."""
        path = self.db.path

        def job():
            db = Database(path)
            try:
                return fn(db)
            finally:
                db.close()

        def failed(message: str) -> None:
            last = message.strip().splitlines()[-1] if message.strip() else message
            kind, sep, rest = last.partition(": ")
            if sep and kind.rsplit(".", 1)[-1].rstrip("_").endswith(("Error", "Exception")):
                last = rest                          # "nexoris_cc.osint.OsintError: msg" → "msg"
            if on_error:
                on_error(last)
            else:
                error(self, "Operation failed", last)

        return run_async(job, on_done, failed)
