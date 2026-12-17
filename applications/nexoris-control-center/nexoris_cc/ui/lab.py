"""Lab page: deploy and control the isolated cybersecurity lab from the GUI.

Long-running engine calls (pull/build/up/reset/snapshot/restore) run in a worker
thread so the window stays responsive; the engine itself only ever builds argv
lists (see nexoris_cc.lab), never a shell string.
"""

from __future__ import annotations

import webbrowser

from PySide6.QtCore import Qt, QThread, Signal
from PySide6.QtWidgets import (
    QHBoxLayout, QLabel, QListWidget, QListWidgetItem, QMessageBox, QPlainTextEdit, QPushButton,
    QInputDialog, QSizePolicy, QVBoxLayout, QWidget,
)

from nexoris_cc.db import Database
from nexoris_cc.lab import Lab, LabError, create_practice_project


class _Worker(QThread):
    """Runs one engine operation off the UI thread."""

    line = Signal(str)
    done = Signal(bool, str)

    def __init__(self, fn, label: str):
        super().__init__()
        self._fn, self._label = fn, label

    def run(self) -> None:
        try:
            self._fn(self.line.emit)
            self.done.emit(True, self._label)
        except LabError as exc:
            self.line.emit(f"error: {exc}")
            self.done.emit(False, self._label)
        except Exception as exc:                       # noqa: BLE001 - surface anything to the console
            self.line.emit(f"unexpected error: {exc}")
            self.done.emit(False, self._label)


class LabPage(QWidget):
    def __init__(self, db: Database, lab: Lab | None = None, main_window=None):
        super().__init__()
        self.db = db
        self.main_window = main_window
        self.lab = lab or Lab()
        self.worker: _Worker | None = None
        self.current: str | None = None

        self.setObjectName("Page")
        root = QHBoxLayout(self)
        root.setContentsMargins(24, 20, 24, 20)
        root.setSpacing(18)

        left = QVBoxLayout()
        title = QLabel("Isolated Lab")
        title.setObjectName("PageTitle")
        left.addWidget(title)
        caption = QLabel("Disposable vulnerable targets on a network with no route out.")
        caption.setObjectName("Muted")
        caption.setWordWrap(True)
        left.addWidget(caption)
        self.app_list = QListWidget()
        self.app_list.setFixedWidth(240)
        for app in self.lab.apps.values():
            item = QListWidgetItem(app.name)
            item.setData(Qt.UserRole, app.id)
            self.app_list.addItem(item)
        self.app_list.currentRowChanged.connect(self._select)
        left.addWidget(self.app_list, 1)
        self.engine_lbl = QLabel()
        self.engine_lbl.setObjectName("Muted")
        self.engine_lbl.setWordWrap(True)
        left.addWidget(self.engine_lbl)
        self.verify_btn = QPushButton("Verify isolation")
        self.verify_btn.clicked.connect(self._verify)
        left.addWidget(self.verify_btn)
        root.addLayout(left)

        right = QVBoxLayout()
        self.name_lbl = QLabel("Select a lab")
        self.name_lbl.setObjectName("PageTitle")
        right.addWidget(self.name_lbl)
        self.state_lbl = QLabel("")
        self.state_lbl.setObjectName("Muted")
        right.addWidget(self.state_lbl)
        self.info = QLabel("")
        self.info.setWordWrap(True)
        self.info.setTextInteractionFlags(Qt.TextBrowserInteraction)
        self.info.setOpenExternalLinks(False)
        self.info.linkActivated.connect(self._open_url)
        right.addWidget(self.info)

        btns = QHBoxLayout()
        self.deploy_btn = QPushButton("Deploy / Start")
        self.deploy_btn.clicked.connect(self._deploy)
        self.stop_btn = QPushButton("Stop")
        self.stop_btn.clicked.connect(self._stop)
        self.reset_btn = QPushButton("Reset")
        self.reset_btn.clicked.connect(self._reset)
        self.snapshot_btn = QPushButton("Snapshot…")
        self.snapshot_btn.clicked.connect(self._snapshot)
        self.restore_btn = QPushButton("Restore…")
        self.restore_btn.clicked.connect(self._restore)
        self.open_btn = QPushButton("Open in browser")
        self.open_btn.clicked.connect(self._open_first)
        self.practice_btn = QPushButton("Create practice project")
        self.practice_btn.clicked.connect(self._practice)
        for b in (self.deploy_btn, self.stop_btn, self.reset_btn, self.snapshot_btn,
                  self.restore_btn, self.open_btn, self.practice_btn):
            btns.addWidget(b)
        btns.addStretch(1)
        right.addLayout(btns)

        self.console = QPlainTextEdit()
        self.console.setReadOnly(True)
        self.console.setObjectName("Console")
        self.console.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Expanding)
        right.addWidget(self.console, 1)
        root.addLayout(right, 1)

        self._refresh_engine()
        if self.app_list.count():
            self.app_list.setCurrentRow(0)

    # -- engine availability ------------------------------------------------
    def _refresh_engine(self) -> None:
        if self.lab.engine.available:
            self.engine_lbl.setText(f"Engine: {self.lab.engine.name}")
            ok = True
        else:
            self.engine_lbl.setText(
                f"{self.lab.engine.name} is not installed. Install it from the Tool Manager "
                "(container tools) to use the lab.")
            ok = False
        for b in (self.deploy_btn, self.stop_btn, self.reset_btn, self.snapshot_btn,
                  self.restore_btn, self.verify_btn):
            b.setEnabled(ok)

    # -- selection ----------------------------------------------------------
    def _select(self, row: int) -> None:
        if row < 0:
            return
        self.current = self.app_list.item(row).data(Qt.UserRole)
        self._render()

    def _render(self) -> None:
        app = self.lab.apps[self.current]
        self.name_lbl.setText(app.name)
        try:
            state = self.lab.status(app.id).state if self.lab.engine.available else "unknown"
        except LabError:
            state = "unknown"
        self.state_lbl.setText(f"State: {state}   ·   {app.category}   ·   {app.licence}")
        parts = ["<div style='color:#E6EDF5'>", f"<p>{app.description}</p>",
                 f"<p style='color:#ffb454'><b>Warning.</b> {app.warning}</p>",
                 f"<p><b>Access.</b> {app.credentials}</p>"]
        if app.urls:
            links = "   ".join(f"<a href='{url}'>{name} ({url})</a>" for name, url in app.urls)
            parts.append(f"<p><b>URLs.</b> {links}</p>")
        if app.exercises:
            items = "".join(f"<li>{e}</li>" for e in app.exercises)
            parts.append(f"<p><b>Exercises.</b></p><ul>{items}</ul>")
        if not app.snapshots and app.snapshot_note:
            parts.append(f"<p><i>{app.snapshot_note}</i></p>")
        parts.append("</div>")
        self.info.setText("".join(parts))
        running = state == "running"
        self.open_btn.setEnabled(running and bool(app.urls))
        self.stop_btn.setEnabled(running)
        self.snapshot_btn.setEnabled(running and app.snapshots)
        self.restore_btn.setEnabled(app.snapshots and bool(self.lab.snapshots(app.id)))
        self.practice_btn.setEnabled(app.category != "active-directory")  # AD lab uses the attack box, not a scan

    # -- operations ---------------------------------------------------------
    def _busy(self) -> bool:
        if self.worker is not None and self.worker.isRunning():
            QMessageBox.information(self, "Busy", "A lab operation is still running.")
            return True
        return False

    def _confirm_vulnerable(self, app, action: str) -> bool:
        return QMessageBox.warning(
            self, "Deliberately vulnerable",
            f"{app.name} is a deliberately vulnerable training target.\n\n{app.warning}\n\n{action}?",
            QMessageBox.Yes | QMessageBox.Cancel, QMessageBox.Cancel) == QMessageBox.Yes

    def _start(self, fn, label: str) -> None:
        self.console.appendPlainText(f"\n$ {label}")
        for b in (self.deploy_btn, self.stop_btn, self.reset_btn, self.snapshot_btn, self.restore_btn):
            b.setEnabled(False)
        self.worker = _Worker(fn, label)
        self.worker.line.connect(lambda m: self.console.appendPlainText(m))
        self.worker.done.connect(self._op_done)
        self.worker.start()

    def _op_done(self, ok: bool, label: str) -> None:
        self.console.appendPlainText(f"# {label}: {'done' if ok else 'failed'}")
        self._render()

    def _deploy(self) -> None:
        if self._busy():
            return
        app = self.lab.apps[self.current]
        if not self._confirm_vulnerable(app, "Deploy and start it on the isolated lab network"):
            return
        aid = app.id

        def job(log):
            self.lab.log = log
            log("pulling / building images (first run can take a few minutes)…")
            self.lab.up(aid)
            for name, ok, detail in self.lab.wait_ready(aid):
                log(f"  [{'ok ' if ok else '… '}] {name}: {detail}")
        self._start(job, f"deploy {aid}")

    def _stop(self) -> None:
        if self._busy():
            return
        aid = self.current
        self._start(lambda log: (setattr(self.lab, "log", log), self.lab.stop(aid))[1], f"stop {aid}")

    def _reset(self) -> None:
        if self._busy():
            return
        app = self.lab.apps[self.current]
        if not self._confirm_vulnerable(app, "Wipe all its data and recreate it from the pinned images"):
            return
        aid = app.id

        def job(log):
            self.lab.log = log
            self.lab.reset(aid)
            for name, ok, detail in self.lab.wait_ready(aid):
                log(f"  [{'ok ' if ok else '… '}] {name}: {detail}")
        self._start(job, f"reset {aid}")

    def _snapshot(self) -> None:
        if self._busy():
            return
        name, ok = QInputDialog.getText(self, "Snapshot", "Name (letters, digits, '.', '_', '-'):")
        if not ok or not name:
            return
        aid = self.current
        self._start(lambda log: (setattr(self.lab, "log", log), self.lab.snapshot(aid, name))[1],
                    f"snapshot {aid}/{name}")

    def _restore(self) -> None:
        if self._busy():
            return
        aid = self.current
        snaps = [s["name"] for s in self.lab.snapshots(aid)]
        if not snaps:
            QMessageBox.information(self, "No snapshots", "This lab has no snapshots yet.")
            return
        name, ok = QInputDialog.getItem(self, "Restore", "Snapshot:", snaps, editable=False)
        if not ok:
            return

        def job(log):
            self.lab.log = log
            self.lab.restore(aid, name)
            for n, okc, detail in self.lab.wait_ready(aid):
                log(f"  [{'ok ' if okc else '… '}] {n}: {detail}")
        self._start(job, f"restore {aid}/{name}")

    def _verify(self) -> None:
        if self._busy():
            return

        def job(log):
            for name, ok, detail in self.lab.verify_isolation():
                log(f"  [{'ok ' if ok else 'FAIL'}] {name}: {detail}")
        self._start(job, "verify isolation")

    def _open_first(self) -> None:
        app = self.lab.apps[self.current]
        if app.urls:
            self._open_url(app.urls[0][1])

    def _open_url(self, url: str) -> None:
        self.db.log("lab.open_url", url)
        webbrowser.open(url)

    def _practice(self) -> None:
        aid = self.current
        try:
            pid = create_practice_project(self.db, aid, self.lab.apps)
        except Exception as exc:                        # noqa: BLE001
            QMessageBox.warning(self, "Could not create project", str(exc))
            return
        QMessageBox.information(
            self, "Practice project created",
            f"A Pentest project scoped to 127.0.0.1 was created for {self.lab.apps[aid].name}.")
        if self.main_window is not None:
            try:
                self.main_window.show_page("pentest")
            except KeyError:
                pass
        self.db.log("lab.practice_project", aid, project_id=pid)
