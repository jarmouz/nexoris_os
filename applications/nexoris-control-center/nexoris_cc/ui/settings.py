"""Settings / Security page: read and verify the system's security posture.

Firewall, AppArmor, file integrity and audit are read through the NEXORIS helper
(pkexec, fixed argv); automatic-update state is read from world-readable config.
Each privileged read runs in a QProcess so the UI never blocks, and the raw
output is shown alongside a parsed summary.
"""

from __future__ import annotations

from PySide6.QtCore import QProcess, QProcessEnvironment, Qt
from PySide6.QtWidgets import (
    QFrame, QGridLayout, QHBoxLayout, QLabel, QMessageBox, QPlainTextEdit, QPushButton,
    QSizePolicy, QVBoxLayout, QWidget,
)

from nexoris_cc import security
from nexoris_cc.db import Database


class _Card(QFrame):
    def __init__(self, title: str, description: str):
        super().__init__()
        self.setObjectName("Card")
        lay = QVBoxLayout(self)
        t = QLabel(title)
        t.setObjectName("CardTitle")
        lay.addWidget(t)
        self.status = QLabel("—")
        self.status.setObjectName("CardValue")
        self.status.setWordWrap(True)
        lay.addWidget(self.status)
        d = QLabel(description)
        d.setObjectName("Muted")
        d.setWordWrap(True)
        lay.addWidget(d)
        self.buttons = QHBoxLayout()
        lay.addLayout(self.buttons)

    def add_button(self, text: str, slot) -> QPushButton:
        b = QPushButton(text)
        b.clicked.connect(slot)
        self.buttons.addWidget(b)
        return b


class SettingsPage(QWidget):
    def __init__(self, db: Database):
        super().__init__()
        self.setObjectName("Page")
        self.db = db
        self.proc: QProcess | None = None
        self._pending: str | None = None

        root = QVBoxLayout(self)
        root.setContentsMargins(24, 20, 24, 20)
        root.setSpacing(14)
        title = QLabel("Security & Settings")
        title.setObjectName("PageTitle")
        root.addWidget(title)
        caption = QLabel("Read and verify this system's security posture. Privileged reads ask for "
                         "authentication and go through the NEXORIS helper.")
        caption.setObjectName("Muted")
        caption.setWordWrap(True)
        root.addWidget(caption)

        grid = QGridLayout()
        grid.setSpacing(14)
        self.fw = _Card("Firewall (nftables)", "The default-deny ruleset that confines the host and the lab bridge.")
        self.fw.add_button("Show ruleset", lambda: self._run("firewall-status"))
        self.aa = _Card("AppArmor", "Mandatory-access-control profiles in enforce or complain mode.")
        self.aa.add_button("Refresh", lambda: self._run("apparmor-status"))
        self.integrity = _Card("File integrity (AIDE)", "Compare the system against the integrity database.")
        self.integrity.add_button("Check now", lambda: self._run("integrity-check"))
        self.integrity.add_button("Rebuild baseline", self._rebuild_integrity)
        self.audit = _Card("Audit (auditd)", "Kernel audit logging of security-relevant events.")
        self.audit.add_button("Status", lambda: self._run("audit-status"))
        self.updates = _Card("Automatic security updates", "unattended-upgrades applies security fixes.")
        self.updates.add_button("Refresh", self._refresh_updates)
        for i, card in enumerate((self.fw, self.aa, self.integrity, self.audit, self.updates)):
            grid.addWidget(card, i // 2, i % 2)
        root.addLayout(grid)

        self.console = QPlainTextEdit()
        self.console.setReadOnly(True)
        self.console.setObjectName("Console")
        self.console.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Expanding)
        root.addWidget(self.console, 1)

        self._refresh_updates()

    # -- privileged reads ---------------------------------------------------
    def _busy(self) -> bool:
        if self.proc is not None and self.proc.state() != QProcess.NotRunning:
            QMessageBox.information(self, "Busy", "Another security action is still running.")
            return True
        return False

    def _run(self, action: str) -> None:
        if self._busy():
            return
        argv = list(security.helper_command(action))
        self._pending = action
        self.console.appendPlainText(f"\n$ {' '.join(argv)}")
        self.proc = QProcess(self)
        env = QProcessEnvironment.systemEnvironment()
        self.proc.setProcessEnvironment(env)
        self.proc.setProcessChannelMode(QProcess.MergedChannels)
        self.proc.finished.connect(lambda code, _s: self._finished(action, code))
        self.proc.errorOccurred.connect(self._error)
        self.db.log(f"security.{action}.start")
        self.proc.start(argv[0], argv[1:])

    def _finished(self, action: str, code: int) -> None:
        out = bytes(self.proc.readAllStandardOutput()).decode("utf-8", "replace") if self.proc else ""
        self.console.appendPlainText(out.rstrip())
        self.console.appendPlainText(f"# exit {code}")
        self._apply(action, out, code)
        self.db.log(f"security.{action}", outcome="ok" if code == 0 else "nonzero", exit_code=code)
        self._pending = None

    def _error(self, _err) -> None:
        if self._pending:
            self.console.appendPlainText(f"! could not run (authentication cancelled or helper missing)")
            self.db.log(f"security.{self._pending}", outcome="failed")
            self._pending = None

    def _apply(self, action: str, out: str, code: int) -> None:
        if action == "firewall-status":
            n = out.count("chain ")
            self.fw.status.setText(f"active · {n} chains" if code == 0 and out.strip() else "unavailable")
        elif action == "apparmor-status":
            s = security.parse_apparmor(out)
            self.aa.status.setText(
                f"{s.enforce} enforce · {s.complain} complain · {s.processes} confined procs"
                if s.loaded else "not loaded (installed systems load profiles)")
        elif action == "integrity-check":
            r = security.parse_integrity(out, code)
            self.integrity.status.setText(r.summary)
        elif action == "audit-status":
            enabled, summary = security.parse_audit(out)
            self.audit.status.setText(f"{'enabled' if enabled else 'disabled'} · {summary}")

    def _rebuild_integrity(self) -> None:
        if self._busy():
            return
        if QMessageBox.warning(
                self, "Rebuild integrity baseline",
                "This replaces the AIDE database with the current state of the system. Only do this "
                "after changes you made and trust — afterwards every current file is treated as known-good.\n\n"
                "Rebuild the baseline now?",
                QMessageBox.Yes | QMessageBox.Cancel, QMessageBox.Cancel) != QMessageBox.Yes:
            return
        self._run("integrity-init")

    def _refresh_updates(self) -> None:
        on, detail = security.auto_updates_enabled()
        self.updates.status.setText(("on · " if on else "off · ") + detail)
