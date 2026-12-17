"""Workspace page: engagement projects with an enforced, authorised scope.

Shared by the Pentest, Red Team, DFIR and OSINT workspaces in Milestone 1.
Kind-specific features (scan profiles, ATT&CK planning, custody UI, OSINT
collectors) arrive in Phase 6; their data model already exists in db.py.
"""

from __future__ import annotations

from PySide6.QtCore import QDate, Qt
from PySide6.QtWidgets import (
    QAbstractItemView, QDateEdit, QDialog, QDialogButtonBox, QFormLayout, QHBoxLayout, QHeaderView,
    QLabel, QLineEdit, QListWidget, QListWidgetItem, QMessageBox, QPlainTextEdit, QPushButton,
    QRadioButton, QSplitter, QTableWidget, QTableWidgetItem, QVBoxLayout, QWidget,
)

from nexoris_cc.db import Database
from nexoris_cc.scope import ScopeError
from nexoris_cc.ui.theme import TOKENS
from nexoris_cc.ui.widgets import Card, page_header

KIND_TEXT = {
    "pentest": ("Pentest Workspace", "Assessment projects with an authorised target scope. Every scan launched from "
                "NEXORIS is checked against it.",
                "Next (Phase 6): scan profiles, Nmap/Nuclei import, findings, evidence and PDF reports."),
    "redteam": ("Red Team Workspace", "Adversary-simulation engagements bound to Rules of Engagement and scope.",
                "Next (Phase 6): ATT&CK technique planning, campaigns, Caldera and Atomic Red Team integration."),
    "dfir": ("DFIR Workspace", "Investigation cases. Evidence is hashed on intake and tracked with a "
             "tamper-evident chain of custody.",
             "Next (Phase 6): evidence intake UI, hash verification, timelines, memory/disk analysis launchers."),
    "osint": ("OSINT Workspace", "Lawful public-source research tied to an authorised investigation.",
              "Next (Phase 6): DNS, certificate-transparency and asset-discovery collectors with evidence export."),
}


class NewProjectDialog(QDialog):
    def __init__(self, kind: str, parent: QWidget | None = None):
        super().__init__(parent)
        self.setWindowTitle("New project")
        self.setMinimumWidth(460)
        form = QFormLayout(self)
        self.name = QLineEdit()
        self.client = QLineEdit()
        self.auth_ref = QLineEdit(placeholderText="Contract / statement of work / ticket reference")
        self.auth_by = QLineEdit(placeholderText="Name and role of the person who authorised testing")
        self.start = QDateEdit(QDate.currentDate(), calendarPopup=True)
        self.end = QDateEdit(QDate.currentDate().addDays(14), calendarPopup=True)
        self.desc = QPlainTextEdit()
        self.desc.setMaximumHeight(90)
        form.addRow("Name *", self.name)
        form.addRow("Client / organisation", self.client)
        form.addRow("Authorisation reference *", self.auth_ref)
        form.addRow("Authorised by *", self.auth_by)
        form.addRow("Start", self.start)
        form.addRow("End", self.end)
        form.addRow("Description", self.desc)
        note = QLabel("Offensive work is only permitted with written authorisation. "
                      "These fields are recorded in the project and the activity log.")
        note.setWordWrap(True)
        note.setObjectName("Muted")
        form.addRow(note)
        buttons = QDialogButtonBox(QDialogButtonBox.Ok | QDialogButtonBox.Cancel)
        buttons.accepted.connect(self._accept)
        buttons.rejected.connect(self.reject)
        form.addRow(buttons)
        self.kind = kind

    def _accept(self) -> None:
        required = [self.name, self.auth_ref, self.auth_by]
        if self.kind == "dfir":
            required = [self.name]  # internal investigations may not have an external authoriser yet
        if any(not w.text().strip() for w in required):
            QMessageBox.warning(self, "Missing information", "Fill in all fields marked *.")
            return
        if self.end.date() < self.start.date():
            QMessageBox.warning(self, "Dates", "The end date is before the start date.")
            return
        self.accept()


class WorkspacePage(QWidget):
    def __init__(self, kind: str, db: Database, parent: QWidget | None = None):
        super().__init__(parent)
        self.setObjectName("Page")
        self.kind, self.db = kind, db
        title, subtitle, upcoming = KIND_TEXT[kind]

        root = QVBoxLayout(self)
        root.setContentsMargins(28, 24, 28, 24)
        root.setSpacing(12)
        root.addWidget(page_header(title, subtitle))

        split = QSplitter(Qt.Horizontal)
        root.addWidget(split, 1)

        left = QWidget()
        llay = QVBoxLayout(left)
        llay.setContentsMargins(0, 0, 0, 0)
        self.projects = QListWidget()
        self.projects.currentItemChanged.connect(lambda *_: self._show_project())
        new_btn = QPushButton("New project")
        new_btn.setObjectName("Primary")
        new_btn.clicked.connect(self._new_project)
        llay.addWidget(new_btn)
        llay.addWidget(self.projects, 1)
        split.addWidget(left)

        right = QWidget()
        rlay = QVBoxLayout(right)
        rlay.setContentsMargins(0, 0, 0, 0)
        self.summary = QLabel("Create or select a project.")
        self.summary.setWordWrap(True)
        self.summary.setTextFormat(Qt.RichText)
        summary_card = Card("Project")
        summary_card.body.addWidget(self.summary)
        rlay.addWidget(summary_card)

        scope_card = Card("Authorised scope")
        add_row = QHBoxLayout()
        self.scope_input = QLineEdit(placeholderText="IP, CIDR, domain, *.wildcard or https:// URL")
        self.scope_input.returnPressed.connect(self._add_scope)
        self.in_radio = QRadioButton("In scope")
        self.in_radio.setChecked(True)
        self.out_radio = QRadioButton("Exclude")
        add_btn = QPushButton("Add")
        add_btn.clicked.connect(self._add_scope)
        for w in (self.scope_input, self.in_radio, self.out_radio, add_btn):
            add_row.addWidget(w, 1 if w is self.scope_input else 0)
        scope_card.body.addLayout(add_row)
        self.scope_table = QTableWidget(0, 4)
        self.scope_table.setHorizontalHeaderLabels(["", "Type", "Value", "Note"])
        self.scope_table.verticalHeader().setVisible(False)
        self.scope_table.setEditTriggers(QAbstractItemView.NoEditTriggers)
        self.scope_table.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.scope_table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeToContents)
        self.scope_table.horizontalHeader().setStretchLastSection(True)
        scope_card.body.addWidget(self.scope_table)
        rm_btn = QPushButton("Remove selected entry")
        rm_btn.clicked.connect(self._remove_scope)
        scope_card.body.addWidget(rm_btn, 0, Qt.AlignLeft)

        check_row = QHBoxLayout()
        self.check_input = QLineEdit(placeholderText="Check a target before testing it…")
        self.check_input.returnPressed.connect(self._check_target)
        check_btn = QPushButton("Check")
        check_btn.clicked.connect(self._check_target)
        check_row.addWidget(self.check_input, 1)
        check_row.addWidget(check_btn)
        scope_card.body.addLayout(check_row)
        self.check_result = QLabel("")
        self.check_result.setTextFormat(Qt.RichText)
        scope_card.body.addWidget(self.check_result)
        rlay.addWidget(scope_card, 1)

        roadmap = QLabel(upcoming)
        roadmap.setObjectName("Muted")
        roadmap.setWordWrap(True)
        rlay.addWidget(roadmap)
        split.addWidget(right)
        split.setSizes([280, 900])

        self.reload()

    # -------------------------------------------------------------------
    def current_project_id(self) -> int | None:
        item = self.projects.currentItem()
        return item.data(Qt.UserRole) if item else None

    def reload(self, select: int | None = None) -> None:
        self.projects.blockSignals(True)
        self.projects.clear()
        for row in self.db.projects(self.kind):
            item = QListWidgetItem(f"{row['name']}\n{row['client'] or '—'} · {row['status']}")
            item.setData(Qt.UserRole, row["id"])
            self.projects.addItem(item)
            if row["id"] == select:
                self.projects.setCurrentItem(item)
        self.projects.blockSignals(False)
        if self.projects.currentItem() is None and self.projects.count():
            self.projects.setCurrentRow(0)
        self._show_project()

    def _new_project(self) -> None:
        dlg = NewProjectDialog(self.kind, self)
        if dlg.exec() != QDialog.Accepted:
            return
        pid = self.db.create_project(
            dlg.name.text(), self.kind, client=dlg.client.text(), description=dlg.desc.toPlainText(),
            authorization_ref=dlg.auth_ref.text(), authorized_by=dlg.auth_by.text(),
            start_date=dlg.start.date().toString(Qt.ISODate), end_date=dlg.end.date().toString(Qt.ISODate),
        )
        self.reload(select=pid)

    def _show_project(self) -> None:
        pid = self.current_project_id()
        self.check_result.clear()
        if pid is None:
            self.summary.setText("Create or select a project.")
            self.scope_table.setRowCount(0)
            return
        p = self.db.project(pid)
        muted = TOKENS["muted"]
        self.summary.setText(
            f"<b style='font-size:13pt'>{p['name']}</b><br>"
            f"<span style='color:{muted}'>Client:</span> {p['client'] or '—'} &nbsp; "
            f"<span style='color:{muted}'>Status:</span> {p['status']} &nbsp; "
            f"<span style='color:{muted}'>Window:</span> {p['start_date'] or '?'} → {p['end_date'] or '?'}<br>"
            f"<span style='color:{muted}'>Authorisation:</span> {p['authorization_ref'] or '—'} "
            f"(by {p['authorized_by'] or '—'})"
        )
        rows = self.db.scope_rows(pid)
        self.scope_table.setRowCount(len(rows))
        for r, row in enumerate(rows):
            flag = QTableWidgetItem("IN" if row["in_scope"] else "OUT")
            flag.setForeground(Qt.green if row["in_scope"] else Qt.red)
            flag.setData(Qt.UserRole, row["id"])
            for c, item in enumerate((flag, QTableWidgetItem(row["kind"]), QTableWidgetItem(row["value"]),
                                      QTableWidgetItem(row["note"]))):
                self.scope_table.setItem(r, c, item)

    def _add_scope(self) -> None:
        pid = self.current_project_id()
        text = self.scope_input.text().strip()
        if pid is None or not text:
            return
        in_scope = self.in_radio.isChecked()
        try:
            self.db.add_scope(pid, text, in_scope=in_scope)
        except ScopeError as exc:
            if "confirm it explicitly" in str(exc):
                answer = QMessageBox.warning(
                    self, "Very wide range", f"{exc}.\n\nAdd it anyway? Make sure the authorisation covers it.",
                    QMessageBox.Yes | QMessageBox.Cancel, QMessageBox.Cancel)
                if answer != QMessageBox.Yes:
                    return
                self.db.add_scope(pid, text, in_scope=in_scope, allow_wide=True)
            else:
                QMessageBox.warning(self, "Invalid scope entry", str(exc))
                return
        self.scope_input.clear()
        self._show_project()

    def _remove_scope(self) -> None:
        rows = self.scope_table.selectionModel().selectedRows()
        if rows:
            self.db.remove_scope(self.scope_table.item(rows[0].row(), 0).data(Qt.UserRole))
            self._show_project()

    def _check_target(self) -> None:
        pid = self.current_project_id()
        target = self.check_input.text().strip()
        if pid is None or not target:
            return
        allowed, reason = self.db.scope(pid).check(target)
        color = TOKENS["ok"] if allowed else TOKENS["bad"]
        verdict = "IN SCOPE" if allowed else "OUT OF SCOPE"
        self.check_result.setText(f"<b style='color:{color}'>{verdict}</b> — {target}: {reason}")
