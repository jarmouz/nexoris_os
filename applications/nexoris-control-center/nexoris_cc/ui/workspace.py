"""Workspace page: engagement projects, each with tabs suited to its kind.

Pentest   Overview · Assets · Scans · Findings · Evidence · Report
Red Team  Overview · Rules of Engagement · Campaigns · Findings · Evidence · Report
DFIR      Overview · Evidence & custody · Analysis · Timeline · Report
OSINT     Overview · Collection · Evidence · Report
"""

from __future__ import annotations

from PySide6.QtCore import QDate, Qt
from PySide6.QtWidgets import (
    QDateEdit, QDialog, QDialogButtonBox, QFormLayout, QLabel, QLineEdit, QListWidget, QListWidgetItem, QMessageBox,
    QPlainTextEdit, QPushButton, QSplitter, QTabWidget, QVBoxLayout, QWidget,
)

from nexoris_cc.db import Database
from nexoris_cc.ui.widgets import page_header
from nexoris_cc.ui.ws_common import ProjectTab
from nexoris_cc.ui.ws_dfir import AnalysisTab, TimelineTab
from nexoris_cc.ui.ws_osint import CollectTab
from nexoris_cc.ui.ws_pentest import ScansTab
from nexoris_cc.ui.ws_redteam import CampaignsTab, RoeTab
from nexoris_cc.ui.ws_shared import AssetsTab, EvidenceTab, FindingsTab, OverviewTab, ReportTab

KIND_TEXT = {
    "pentest": ("Pentest Workspace", "Assessment projects with an authorised target scope. Every scan launched from "
                "NEXORIS is checked against it."),
    "redteam": ("Red Team Workspace", "Adversary-simulation engagements bound to Rules of Engagement and scope, "
                "planned with MITRE ATT&CK."),
    "dfir": ("DFIR Workspace", "Investigation cases. Evidence is hashed on intake and tracked with a "
             "tamper-evident chain of custody."),
    "osint": ("OSINT Workspace", "Lawful public-source research tied to an authorised investigation."),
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


def build_tabs(kind: str, db: Database, on_changed) -> list[ProjectTab]:
    overview = OverviewTab(db, on_changed)
    if kind == "pentest":
        return [overview, AssetsTab(db), ScansTab(db), FindingsTab(db), EvidenceTab(db), ReportTab(db)]
    if kind == "redteam":
        return [overview, RoeTab(db, on_changed), CampaignsTab(db), FindingsTab(db), EvidenceTab(db), ReportTab(db)]
    if kind == "dfir":
        evidence = EvidenceTab(db, custody=True)
        evidence.title = "Evidence & custody"
        return [overview, evidence, AnalysisTab(db), TimelineTab(db), ReportTab(db)]
    return [overview, CollectTab(db), EvidenceTab(db), ReportTab(db)]


class WorkspacePage(QWidget):
    def __init__(self, kind: str, db: Database, parent: QWidget | None = None):
        super().__init__(parent)
        self.setObjectName("Page")
        self.kind, self.db = kind, db
        title, subtitle = KIND_TEXT[kind]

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

        self.tabs = QTabWidget()
        self.tab_list = build_tabs(kind, db, self._project_changed)
        for tab in self.tab_list:
            self.tabs.addTab(tab, tab.title.replace("&", "&&"))  # a single & would mark a shortcut key
        self.tabs.currentChanged.connect(lambda i: self.tab_list[i].refresh())
        split.addWidget(self.tabs)
        split.setSizes([250, 1000])
        self.overview: OverviewTab = self.tab_list[0]  # type: ignore[assignment]

        self.reload()

    # Milestone 1 API, kept for callers and tests.
    @property
    def scope_input(self):
        return self.overview.scope_input

    @property
    def scope_table(self):
        return self.overview.scope_table

    @property
    def check_input(self):
        return self.overview.check_input

    @property
    def check_result(self):
        return self.overview.check_result

    def _add_scope(self) -> None:
        self.overview._add_scope()

    def _check_target(self) -> None:
        self.overview._check_target()

    def tab(self, cls):
        return next(t for t in self.tab_list if isinstance(t, cls))

    # -------------------------------------------------------------------
    def current_project_id(self) -> int | None:
        item = self.projects.currentItem()
        return item.data(Qt.UserRole) if item else None

    def reload(self, select: int | None = None) -> None:
        select = select if select is not None else self.current_project_id()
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

    def _project_changed(self) -> None:
        self.reload(select=self.current_project_id())

    def _show_project(self) -> None:
        pid = self.current_project_id()
        for tab in self.tab_list:
            tab.set_project(pid)

    def refresh_tabs(self) -> None:
        for tab in self.tab_list:
            tab.refresh()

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
