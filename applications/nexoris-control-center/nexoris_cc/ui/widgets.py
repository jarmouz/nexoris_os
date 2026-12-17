"""Reusable widgets and a small background-task helper."""

from __future__ import annotations

import traceback
from typing import Any, Callable

from PySide6.QtCore import QObject, QRunnable, Qt, QThreadPool, Signal
from PySide6.QtWidgets import QFrame, QHBoxLayout, QLabel, QProgressBar, QVBoxLayout, QWidget

from nexoris_cc.ui.theme import TOKENS


class _Signals(QObject):
    done = Signal(object)
    failed = Signal(str)


class Task(QRunnable):
    """Run ``fn`` on the global thread pool and deliver the result on the GUI thread."""

    def __init__(self, fn: Callable[[], Any]):
        super().__init__()
        self.fn = fn
        self.signals = _Signals()

    def run(self) -> None:  # runs in a worker thread
        try:
            result = self.fn()
        except Exception:  # noqa: BLE001 - reported to the UI
            self._emit(self.signals.failed, traceback.format_exc(limit=3))
        else:
            self._emit(self.signals.done, result)

    @staticmethod
    def _emit(signal, value) -> None:
        try:
            signal.emit(value)
        except RuntimeError:
            # The receiver side was destroyed (application shutting down); nothing to deliver to.
            pass


# Tasks are kept alive here until their result has been delivered on the GUI thread;
# otherwise the Python wrapper (and its signal object) can be collected while a
# queued signal is still pending, and the callback silently never runs.
_ACTIVE: set[Task] = set()


def run_async(fn: Callable[[], Any], on_done: Callable[[Any], None], on_error: Callable[[str], None] | None = None) -> Task:
    task = Task(fn)
    task.setAutoDelete(False)
    _ACTIVE.add(task)

    def finish_ok(result: Any) -> None:
        _ACTIVE.discard(task)
        on_done(result)

    def finish_err(message: str) -> None:
        _ACTIVE.discard(task)
        if on_error:
            on_error(message)

    task.signals.done.connect(finish_ok)
    task.signals.failed.connect(finish_err)
    QThreadPool.globalInstance().start(task)
    return task


class Card(QFrame):
    def __init__(self, title: str = "", parent: QWidget | None = None):
        super().__init__(parent)
        self.setObjectName("Card")
        self.body = QVBoxLayout(self)
        self.body.setContentsMargins(16, 14, 16, 14)
        self.body.setSpacing(8)
        if title:
            label = QLabel(title.upper())
            label.setObjectName("CardTitle")
            self.body.addWidget(label)


class MetricCard(Card):
    """Title, big value, progress bar and a detail line."""

    def __init__(self, title: str, parent: QWidget | None = None):
        super().__init__(title, parent)
        self.value = QLabel("…")
        self.value.setObjectName("CardValue")
        self.bar = QProgressBar()
        self.bar.setTextVisible(False)
        self.bar.setRange(0, 100)
        self.detail = QLabel("")
        self.detail.setObjectName("Muted")
        self.detail.setWordWrap(True)
        for w in (self.value, self.bar, self.detail):
            self.body.addWidget(w)

    def set(self, value: str, percent: float | None, detail: str) -> None:
        self.value.setText(value)
        self.bar.setVisible(percent is not None)
        if percent is not None:
            self.bar.setValue(int(round(percent)))
        self.detail.setText(detail)


def dot(color: str) -> str:
    return f'<span style="color:{color}; font-size:14pt;">●</span>'


def status_color(ok: bool | None) -> str:
    return TOKENS["muted"] if ok is None else (TOKENS["ok"] if ok else TOKENS["warn"])


class StatusTile(Card):
    def __init__(self, title: str, parent: QWidget | None = None):
        super().__init__(title, parent)
        row = QHBoxLayout()
        self.indicator = QLabel()
        self.indicator.setTextFormat(Qt.RichText)
        self.label = QLabel("…")
        self.label.setStyleSheet("font-size: 12pt; font-weight: 600;")
        row.addWidget(self.indicator)
        row.addWidget(self.label, 1)
        self.body.addLayout(row)
        self.detail = QLabel("")
        self.detail.setObjectName("Muted")
        self.detail.setWordWrap(True)
        self.body.addWidget(self.detail)

    def set(self, ok: bool | None, label: str, detail: str = "") -> None:
        self.indicator.setText(dot(status_color(ok)))
        self.label.setText(label)
        self.detail.setText(detail)
        self.setToolTip(detail)


def page_header(title: str, subtitle: str) -> QWidget:
    w = QWidget()
    lay = QVBoxLayout(w)
    lay.setContentsMargins(0, 0, 0, 8)
    lay.setSpacing(2)
    t = QLabel(title)
    t.setObjectName("PageTitle")
    s = QLabel(subtitle)
    s.setObjectName("PageSubtitle")
    s.setWordWrap(True)
    lay.addWidget(t)
    lay.addWidget(s)
    return w
