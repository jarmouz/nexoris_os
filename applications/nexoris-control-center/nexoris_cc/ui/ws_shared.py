"""Workspace tabs used by several kinds: overview & scope, assets, findings, evidence, report."""

from __future__ import annotations

import json
from html import escape
from pathlib import Path

from PySide6.QtCore import QDate, Qt, QUrl
from PySide6.QtGui import QDesktopServices
from PySide6.QtWidgets import (
    QCheckBox, QComboBox, QDateEdit, QDialog, QDialogButtonBox, QDoubleSpinBox, QFileDialog, QFormLayout, QHBoxLayout,
    QInputDialog, QLabel, QLineEdit, QMessageBox, QPlainTextEdit, QPushButton, QRadioButton, QSplitter, QVBoxLayout,
    QWidget,
)

from nexoris_cc import cvss, importers, reports
from nexoris_cc.db import CUSTODY_ACTIONS, SEVERITIES, Database
from nexoris_cc.scope import ScopeError
from nexoris_cc.ui.theme import TOKENS
from nexoris_cc.ui.widgets import Card
from nexoris_cc.ui.ws_common import (
    ProjectTab, error, fill_table, html_status, make_table, muted, selected_id, severity_color,
)

PROJECT_STATUSES = ("planning", "active", "reporting", "closed", "archived")


# --- Overview & scope ----------------------------------------------------------------
class EditProjectDialog(QDialog):
    def __init__(self, row, parent: QWidget | None = None):
        super().__init__(parent)
        self.setWindowTitle("Edit project")
        self.setMinimumWidth(460)
        form = QFormLayout(self)
        self.name = QLineEdit(row["name"])
        self.client = QLineEdit(row["client"])
        self.auth_ref = QLineEdit(row["authorization_ref"])
        self.auth_by = QLineEdit(row["authorized_by"])
        self.start = QDateEdit(QDate.fromString(row["start_date"] or "", Qt.ISODate) if row["start_date"]
                               else QDate.currentDate(), calendarPopup=True)
        self.end = QDateEdit(QDate.fromString(row["end_date"] or "", Qt.ISODate) if row["end_date"]
                             else QDate.currentDate(), calendarPopup=True)
        self.desc = QPlainTextEdit(row["description"])
        self.desc.setMaximumHeight(110)
        for label, w in (("Name *", self.name), ("Client / organisation", self.client),
                         ("Authorisation reference", self.auth_ref), ("Authorised by", self.auth_by),
                         ("Start", self.start), ("End", self.end), ("Description", self.desc)):
            form.addRow(label, w)
        buttons = QDialogButtonBox(QDialogButtonBox.Ok | QDialogButtonBox.Cancel)
        buttons.accepted.connect(self._accept)
        buttons.rejected.connect(self.reject)
        form.addRow(buttons)

    def _accept(self) -> None:
        if not self.name.text().strip():
            error(self, "Missing information", "The project needs a name.")
            return
        if self.end.date() < self.start.date():
            error(self, "Dates", "The end date is before the start date.")
            return
        self.accept()

    def values(self) -> dict:
        return {"name": self.name.text().strip(), "client": self.client.text().strip(),
                "authorization_ref": self.auth_ref.text().strip(), "authorized_by": self.auth_by.text().strip(),
                "start_date": self.start.date().toString(Qt.ISODate), "end_date": self.end.date().toString(Qt.ISODate),
                "description": self.desc.toPlainText()}


class OverviewTab(ProjectTab):
    title = "Overview"

    def __init__(self, db: Database, on_changed, parent: QWidget | None = None):
        super().__init__(db, parent)
        self.on_changed = on_changed
        lay = QVBoxLayout(self)
        lay.setContentsMargins(8, 8, 8, 8)

        card = Card("Project")
        self.summary = QLabel()
        self.summary.setWordWrap(True)
        self.summary.setTextFormat(Qt.RichText)
        card.body.addWidget(self.summary)
        row = QHBoxLayout()
        edit = QPushButton("Edit details")
        edit.clicked.connect(self._edit)
        self.status = QComboBox()
        self.status.addItems(PROJECT_STATUSES)
        self.status.activated.connect(self._set_status)
        row.addWidget(edit)
        row.addWidget(QLabel("Status"))
        row.addWidget(self.status)
        row.addStretch(1)
        card.body.addLayout(row)
        lay.addWidget(card)

        scope_card = Card("Authorised scope")
        add_row = QHBoxLayout()
        self.scope_input = QLineEdit(placeholderText="IP, CIDR, domain, *.wildcard or https:// URL")
        self.scope_input.returnPressed.connect(self._add_scope)
        self.scope_note = QLineEdit(placeholderText="Note (optional)")
        self.in_radio = QRadioButton("In scope")
        self.in_radio.setChecked(True)
        self.out_radio = QRadioButton("Exclude")
        add_btn = QPushButton("Add")
        add_btn.clicked.connect(self._add_scope)
        for w, s in ((self.scope_input, 3), (self.scope_note, 2), (self.in_radio, 0), (self.out_radio, 0), (add_btn, 0)):
            add_row.addWidget(w, s)
        scope_card.body.addLayout(add_row)
        self.scope_table = make_table(["", "Type", "Value", "Note"])
        scope_card.body.addWidget(self.scope_table, 1)
        rm = QPushButton("Remove selected entry")
        rm.clicked.connect(self._remove_scope)
        scope_card.body.addWidget(rm, 0, Qt.AlignLeft)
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
        lay.addWidget(scope_card, 1)

    def refresh(self) -> None:
        self.check_result.clear()
        if self.project_id is None:
            self.summary.setText("Create or select a project.")
            self.scope_table.setRowCount(0)
            return
        p = self.db.project(self.project_id)
        m = TOKENS["muted"]
        roe = ""
        if p["kind"] == "redteam":
            active = self.db.active_roe(self.project_id)
            roe = "<br>" + (html_status(True, f"Rules of Engagement valid until {escape(active['valid_to'])}") if active
                            else html_status(False, "No Rules of Engagement valid today — testing is blocked"))
        self.summary.setText(
            f"<b style='font-size:13pt'>{escape(p['name'])}</b><br>"
            f"<span style='color:{m}'>Client:</span> {escape(p['client'] or '—')} &nbsp; "
            f"<span style='color:{m}'>Window:</span> {escape(p['start_date'] or '?')} → {escape(p['end_date'] or '?')}<br>"
            f"<span style='color:{m}'>Authorisation:</span> {escape(p['authorization_ref'] or '—')} "
            f"(by {escape(p['authorized_by'] or '—')})" + roe +
            (f"<br><span style='color:{m}'>{escape(p['description'][:400])}</span>" if p["description"] else ""))
        self.status.setCurrentText(p["status"])
        rows = self.db.scope_rows(self.project_id)
        fill_table(self.scope_table, [["IN" if r["in_scope"] else "OUT", r["kind"], r["value"], r["note"]] for r in rows],
                   ids=[r["id"] for r in rows], colors={0: lambda v: TOKENS["ok"] if v == "IN" else TOKENS["bad"]})

    def _edit(self) -> None:
        dlg = EditProjectDialog(self.db.project(self.project_id), self)
        if dlg.exec() == QDialog.Accepted:
            self.db.update_project(self.project_id, **dlg.values())
            self.on_changed()

    def _set_status(self) -> None:
        status = self.status.currentText()
        if status in ("closed", "archived"):
            if QMessageBox.question(self, "Close project",
                                    f"Mark the project {status}? Scans and collection stop being allowed.") \
                    != QMessageBox.Yes:
                self.refresh()
                return
        self.db.set_project_status(self.project_id, status)
        self.on_changed()

    def _add_scope(self) -> None:
        text = self.scope_input.text().strip()
        if self.project_id is None or not text:
            return
        in_scope, note = self.in_radio.isChecked(), self.scope_note.text().strip()
        try:
            self.db.add_scope(self.project_id, text, in_scope=in_scope, note=note)
        except ScopeError as exc:
            if "confirm it explicitly" not in str(exc):
                error(self, "Invalid scope entry", str(exc))
                return
            if QMessageBox.warning(self, "Very wide range", f"{exc}.\n\nAdd it anyway? Make sure the authorisation "
                                   "covers it.", QMessageBox.Yes | QMessageBox.Cancel, QMessageBox.Cancel) \
                    != QMessageBox.Yes:
                return
            self.db.add_scope(self.project_id, text, in_scope=in_scope, note=note, allow_wide=True)
        self.scope_input.clear()
        self.scope_note.clear()
        self.refresh()

    def _remove_scope(self) -> None:
        sid = selected_id(self.scope_table)
        if sid is not None:
            self.db.remove_scope(sid)
            self.refresh()

    def _check_target(self) -> None:
        target = self.check_input.text().strip()
        if self.project_id is None or not target:
            return
        allowed, reason = self.db.scope(self.project_id).check(target)
        verdict = html_status(allowed, "IN SCOPE" if allowed else "OUT OF SCOPE")
        self.check_result.setText(f"{verdict} — {escape(target)}: {escape(reason)}")


# --- Assets ----------------------------------------------------------------------------
class AssetsTab(ProjectTab):
    title = "Assets"

    def __init__(self, db: Database, parent: QWidget | None = None):
        super().__init__(db, parent)
        lay = QVBoxLayout(self)
        lay.setContentsMargins(8, 8, 8, 8)
        top = QHBoxLayout()
        imp = QPushButton("Import scan results…")
        imp.setToolTip("Nmap XML, nuclei JSONL or WhatWeb JSON produced elsewhere; out-of-scope hosts are skipped.")
        imp.clicked.connect(self._import)
        top.addWidget(muted("Hosts, domains and URLs found by scans and imports. Only in-scope assets are stored."), 1)
        top.addWidget(imp)
        lay.addLayout(top)
        split = QSplitter(Qt.Vertical)
        self.assets = make_table(["Asset", "Kind", "Name", "OS", "Open ports", "Notes"])
        self.assets.itemSelectionChanged.connect(self._show_services)
        self.services = make_table(["Port", "Protocol", "State", "Service", "Product", "Version"])
        split.addWidget(self.assets)
        split.addWidget(self.services)
        split.setSizes([400, 200])
        lay.addWidget(split, 1)

    def refresh(self) -> None:
        self.services.setRowCount(0)
        if self.project_id is None:
            self.assets.setRowCount(0)
            return
        rows = self.db.assets(self.project_id)
        fill_table(self.assets, [[a["value"], a["kind"], a["hostname"], a["os"], a["open_ports"], a["notes"]]
                                 for a in rows], ids=[a["id"] for a in rows])

    def _show_services(self) -> None:
        aid = selected_id(self.assets)
        rows = self.db.services(aid) if aid else []
        fill_table(self.services, [[s["port"], s["protocol"], s["state"], s["name"], s["product"], s["version"]]
                                   for s in rows])

    def _import(self) -> None:
        path, _ = QFileDialog.getOpenFileName(self, "Import scan results", str(Path.home()),
                                              "Scanner output (*.xml *.jsonl *.json);;All files (*)")
        if not path:
            return
        try:
            result = importers.import_file(self.db, self.project_id, None, Path(path))
        except (importers.ImportError_, OSError) as exc:
            error(self, "Import failed", str(exc))
            return
        self.db.add_evidence(self.project_id, Path(path), f"Imported {Path(path).name}", kind="scan-output")
        QMessageBox.information(self, "Import finished", result.summary())
        self.refresh()


# --- Findings ----------------------------------------------------------------------------
class FindingDialog(QDialog):
    def __init__(self, db: Database, project_id: int, row=None, parent: QWidget | None = None):
        super().__init__(parent)
        self.setWindowTitle("Edit finding" if row else "New finding")
        self.setMinimumWidth(620)
        form = QFormLayout(self)
        self.title_edit = QLineEdit(row["title"] if row else "")
        self.severity = QComboBox()
        self.severity.addItems(list(reversed(SEVERITIES)))
        self.severity.setCurrentText(row["severity"] if row else "medium")
        self.status = QComboBox()
        self.status.addItems(list(Database.FINDING_STATUSES))
        self.status.setCurrentText(row["status"] if row else "open")
        self.vector = QLineEdit(row["cvss_vector"] if row else "")
        self.vector.setPlaceholderText("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
        self.vector.textChanged.connect(self._vector_changed)
        self.score = QDoubleSpinBox()
        self.score.setRange(0, 10)
        self.score.setDecimals(1)
        self.score.setSpecialValueText("—")
        self.score.setValue(row["cvss_score"] or 0 if row else 0)
        self.vector_note = QLabel("")
        self.vector_note.setObjectName("Muted")
        self.asset = QComboBox()
        self.asset.addItem("—", None)
        for a in db.assets(project_id):
            self.asset.addItem(f"{a['value']} {a['hostname']}".strip(), a["id"])
            if row and row["asset_id"] == a["id"]:
                self.asset.setCurrentIndex(self.asset.count() - 1)
        self.description = QPlainTextEdit(row["description"] if row else "")
        self.impact = QPlainTextEdit(row["impact"] if row else "")
        self.remediation = QPlainTextEdit(row["remediation"] if row else "")
        for w in (self.description, self.impact, self.remediation):
            w.setMaximumHeight(90)
        self.references = QPlainTextEdit("\n".join(json.loads(row["references_json"])) if row else "")
        self.references.setMaximumHeight(60)
        self.references.setPlaceholderText("One URL or reference per line")
        self.attack = QLineEdit(", ".join(json.loads(row["attack_ids_json"])) if row else "")
        self.attack.setPlaceholderText("ATT&CK technique IDs, e.g. T1190, T1078.004")
        for label, w in (("Title *", self.title_edit), ("Severity", self.severity), ("Status", self.status),
                         ("CVSS v3.1 vector", self.vector), ("CVSS score", self.score), ("", self.vector_note),
                         ("Affected asset", self.asset), ("Description", self.description), ("Impact", self.impact),
                         ("Remediation", self.remediation), ("References", self.references),
                         ("ATT&CK", self.attack)):
            form.addRow(label, w)
        buttons = QDialogButtonBox(QDialogButtonBox.Ok | QDialogButtonBox.Cancel)
        buttons.accepted.connect(self._accept)
        buttons.rejected.connect(self.reject)
        form.addRow(buttons)
        self._vector_changed()

    def _vector_changed(self) -> None:
        text = self.vector.text().strip()
        if not text:
            self.vector_note.setText("")
            self.score.setEnabled(True)
            return
        try:
            score = cvss.base_score(text)
        except cvss.CvssError as exc:
            self.vector_note.setText(f"Invalid vector: {exc}")
            self.score.setEnabled(True)
            return
        self.score.setValue(score)
        self.score.setEnabled(False)
        suggested = cvss.severity(score)
        self.vector_note.setText(f"Base score {score:.1f} → {suggested}")
        self.severity.setCurrentText(suggested)

    def _accept(self) -> None:
        if not self.title_edit.text().strip():
            error(self, "Missing information", "A finding needs a title.")
            return
        if self.vector.text().strip():
            try:
                cvss.base_score(self.vector.text())
            except cvss.CvssError as exc:
                error(self, "CVSS vector", str(exc))
                return
        attack = [a.strip().upper() for a in self.attack.text().split(",") if a.strip()]
        if any(not (a.startswith("T") and a[1:].replace(".", "").isdigit()) for a in attack):
            error(self, "ATT&CK", "Technique IDs look like T1190 or T1078.004.")
            return
        self.accept()

    def values(self) -> dict:
        score = self.score.value() if self.score.value() > 0 or self.vector.text().strip() else None
        return {"title": self.title_edit.text().strip(), "severity": self.severity.currentText(),
                "status": self.status.currentText(), "cvss_vector": self.vector.text().strip(), "cvss_score": score,
                "asset_id": self.asset.currentData(), "description": self.description.toPlainText().strip(),
                "impact": self.impact.toPlainText().strip(), "remediation": self.remediation.toPlainText().strip(),
                "references": [r.strip() for r in self.references.toPlainText().splitlines() if r.strip()],
                "attack_ids": [a.strip().upper() for a in self.attack.text().split(",") if a.strip()]}


class FindingsTab(ProjectTab):
    title = "Findings"

    def __init__(self, db: Database, parent: QWidget | None = None):
        super().__init__(db, parent)
        lay = QVBoxLayout(self)
        lay.setContentsMargins(8, 8, 8, 8)
        row = QHBoxLayout()
        new = QPushButton("New finding")
        new.setObjectName("Primary")
        new.clicked.connect(self._new)
        edit = QPushButton("Edit")
        edit.clicked.connect(self._edit)
        attach = QPushButton("Attach evidence…")
        attach.clicked.connect(self._attach)
        delete = QPushButton("Delete")
        delete.setObjectName("Danger")
        delete.clicked.connect(self._delete)
        for b in (new, edit, attach, delete):
            row.addWidget(b)
        row.addStretch(1)
        self.counts = QLabel("")
        self.counts.setTextFormat(Qt.RichText)
        row.addWidget(self.counts)
        lay.addLayout(row)
        self.table = make_table(["Severity", "Title", "Status", "CVSS", "Asset", "Evidence", "Source"], stretch=1)
        self.table.doubleClicked.connect(lambda *_: self._edit())
        lay.addWidget(self.table, 1)

    def refresh(self) -> None:
        if self.project_id is None:
            self.table.setRowCount(0)
            return
        rows = self.db.findings(self.project_id)
        assets = {a["id"]: a["value"] for a in self.db.assets(self.project_id)}
        ev_count: dict[int, int] = {}
        for e in self.db.evidence_items(self.project_id):
            if e["finding_id"]:
                ev_count[e["finding_id"]] = ev_count.get(e["finding_id"], 0) + 1
        fill_table(self.table, [[f["severity"].upper(), f["title"], f["status"],
                                 f"{f['cvss_score']:.1f}" if f["cvss_score"] is not None else "",
                                 assets.get(f["asset_id"], ""), ev_count.get(f["id"], ""),
                                 f["source_ref"].split(":")[0] if f["source_ref"] else "manual"] for f in rows],
                   ids=[f["id"] for f in rows], colors={0: severity_color})
        counts = {s: 0 for s in SEVERITIES}
        for f in rows:
            if f["status"] != "false_positive":
                counts[f["severity"]] += 1
        self.counts.setText(" &nbsp; ".join(
            f"<span style='color:{severity_color(s)}'>{s}: <b>{counts[s]}</b></span>" for s in reversed(SEVERITIES)))

    def _new(self) -> None:
        dlg = FindingDialog(self.db, self.project_id, parent=self)
        if dlg.exec() == QDialog.Accepted:
            v = dlg.values()
            self.db.add_finding(self.project_id, v.pop("title"), v.pop("severity"), **v)
            self.refresh()

    def _edit(self) -> None:
        fid = selected_id(self.table)
        if fid is None:
            return
        dlg = FindingDialog(self.db, self.project_id, self.db.finding(fid), self)
        if dlg.exec() == QDialog.Accepted:
            v = dlg.values()
            self.db.update_finding(fid, references=v.pop("references"), attack_ids=v.pop("attack_ids"), **v)
            self.refresh()

    def _attach(self) -> None:
        fid = selected_id(self.table)
        if fid is None:
            error(self, "Attach evidence", "Select a finding first.")
            return
        path, _ = QFileDialog.getOpenFileName(self, "Evidence for this finding", str(Path.home()))
        if not path:
            return
        label, ok = QInputDialog.getText(self, "Evidence label", "Describe the item:", text=Path(path).name)
        if not ok:
            return
        kind = "screenshot" if Path(path).suffix.lower() in (".png", ".jpg", ".jpeg", ".webp") else "file"
        self.db.add_evidence(self.project_id, Path(path), label or Path(path).name, kind=kind, finding_id=fid)
        self.refresh()

    def _delete(self) -> None:
        fid = selected_id(self.table)
        if fid is not None and QMessageBox.question(self, "Delete finding", "Delete this finding? Its evidence is "
                                                    "kept and unlinked.") == QMessageBox.Yes:
            self.db.delete_finding(fid)
            self.refresh()


# --- Evidence & custody ---------------------------------------------------------------------
class CustodyDialog(QDialog):
    def __init__(self, parent: QWidget | None = None):
        super().__init__(parent)
        self.setWindowTitle("Custody event")
        form = QFormLayout(self)
        self.action = QComboBox()
        self.action.addItems([a for a in CUSTODY_ACTIONS if a != "acquired"])
        self.actor = QLineEdit(__import__("os").environ.get("USER", ""))
        self.location = QLineEdit()
        self.note = QLineEdit()
        for label, w in (("Action", self.action), ("Actor *", self.actor), ("Location", self.location),
                         ("Note", self.note)):
            form.addRow(label, w)
        buttons = QDialogButtonBox(QDialogButtonBox.Ok | QDialogButtonBox.Cancel)
        buttons.accepted.connect(lambda: self.accept() if self.actor.text().strip() else
                                 error(self, "Custody", "Name the person responsible."))
        buttons.rejected.connect(self.reject)
        form.addRow(buttons)


class EvidenceTab(ProjectTab):
    title = "Evidence"

    def __init__(self, db: Database, custody: bool = False, parent: QWidget | None = None):
        super().__init__(db, parent)
        self.custody = custody
        lay = QVBoxLayout(self)
        lay.setContentsMargins(8, 8, 8, 8)
        row = QHBoxLayout()
        add = QPushButton("Add evidence…")
        add.setObjectName("Primary")
        add.clicked.connect(self._add)
        self.keep_copy = QCheckBox("Keep a read-only copy in the project")
        self.keep_copy.setChecked(True)
        self.keep_copy.setToolTip("Untick for large disk or memory images: they are hashed in place.")
        verify = QPushButton("Verify all")
        verify.clicked.connect(self._verify_all)
        event = QPushButton("Add custody event…")
        event.clicked.connect(self._custody_event)
        folder = QPushButton("Open folder")
        folder.clicked.connect(self._open_folder)
        for w in (add, self.keep_copy, verify, event, folder):
            row.addWidget(w)
        row.addStretch(1)
        lay.addLayout(row)
        split = QSplitter(Qt.Vertical)
        self.table = make_table(["#", "Item", "Kind", "SHA-256", "Bytes", "Collected (UTC)", "Integrity"], stretch=1)
        self.table.itemSelectionChanged.connect(self._show_chain)
        self.chain = make_table(["Time (UTC)", "Action", "Actor", "Location", "Note", "Entry hash"], stretch=4)
        self.chain_status = QLabel("")
        self.chain_status.setTextFormat(Qt.RichText)
        lower = QWidget()
        ll = QVBoxLayout(lower)
        ll.setContentsMargins(0, 0, 0, 0)
        ll.addWidget(self.chain_status)
        ll.addWidget(self.chain, 1)
        split.addWidget(self.table)
        split.addWidget(lower)
        split.setSizes([380, 220])
        lay.addWidget(split, 1)
        self._integrity: dict[int, str] = {}

    def refresh(self) -> None:
        self.chain.setRowCount(0)
        self.chain_status.clear()
        if self.project_id is None:
            self.table.setRowCount(0)
            return
        rows = self.db.evidence_items(self.project_id)
        fill_table(self.table, [[e["id"], e["label"], e["kind"], e["sha256"], f"{e['size_bytes']:,}", e["collected_at"],
                                 self._integrity.get(e["id"], "not checked")] for e in rows],
                   ids=[e["id"] for e in rows],
                   colors={6: lambda v: TOKENS["ok"] if v == "verified" else (TOKENS["muted"] if v == "not checked"
                                                                               else TOKENS["bad"])})

    def _add(self) -> None:
        path, _ = QFileDialog.getOpenFileName(self, "Add evidence", str(Path.home()))
        if not path:
            return
        label, ok = QInputDialog.getText(self, "Evidence label", "Describe the item:", text=Path(path).name)
        if not ok:
            return
        location, _ = QInputDialog.getText(self, "Location", "Where is the original kept? (optional)")
        store = self.keep_copy.isChecked()
        self.setEnabled(False)

        def done(_eid):
            self.setEnabled(True)
            self.refresh()

        def failed(msg):
            self.setEnabled(True)
            error(self, "Evidence", msg)

        pid = self.project_id
        self.in_background(lambda db: db.add_evidence(pid, Path(path), label or Path(path).name, location=location,
                                                      store=store), done, failed)

    def _verify_all(self) -> None:
        pid = self.project_id

        def job(db):
            from nexoris_cc.dfir import verify_all
            return verify_all(db, pid)

        def done(results):
            bad = 0
            for eid, _label, f_ok, f_why, c_ok, c_why in results:
                self._integrity[eid] = "verified" if f_ok and c_ok else (f_why if not f_ok else f"custody: {c_why}")
                bad += not (f_ok and c_ok)
            self.refresh()
            QMessageBox.information(self, "Verification", f"{len(results)} item(s) checked: "
                                    + ("all hashes and custody chains are intact." if not bad
                                       else f"{bad} item(s) FAILED. See the Integrity column."))
        self.in_background(job, done)

    def _show_chain(self) -> None:
        eid = selected_id(self.table)
        if eid is None:
            return
        chain = self.db.custody_chain(eid)
        fill_table(self.chain, [[c["at"], c["action"], c["actor"], c["location"], c["note"], c["entry_hash"][:16] + "…"]
                                for c in chain])
        ok, why = self.db.verify_custody_chain(eid)
        self.chain_status.setText(f"Chain of custody for #{eid}: " + html_status(ok, why))

    def _custody_event(self) -> None:
        eid = selected_id(self.table)
        if eid is None:
            error(self, "Custody", "Select an evidence item first.")
            return
        dlg = CustodyDialog(self)
        if dlg.exec() == QDialog.Accepted:
            self.db.add_custody_event(eid, dlg.action.currentText(), dlg.actor.text().strip(),
                                      dlg.location.text().strip(), dlg.note.text().strip())
            self._show_chain()

    def _open_folder(self) -> None:
        QDesktopServices.openUrl(QUrl.fromLocalFile(str(self.db.project_folder(self.project_id))))


# --- Report ---------------------------------------------------------------------------------
class ReportTab(ProjectTab):
    title = "Report"

    def __init__(self, db: Database, parent: QWidget | None = None):
        super().__init__(db, parent)
        lay = QVBoxLayout(self)
        lay.setContentsMargins(8, 8, 8, 8)
        lay.addWidget(muted("The PDF report is assembled from this project: authorisation, scope, testing activity, "
                            "assets, findings, campaigns, timeline, evidence (re-hashed while the report is built), "
                            "chain of custody and the activity log. Each report is hashed and kept as evidence."))
        row = QHBoxLayout()
        gen = QPushButton("Generate PDF report")
        gen.setObjectName("Primary")
        gen.clicked.connect(self.generate)
        self.open_btn = QPushButton("Open selected")
        self.open_btn.clicked.connect(self._open)
        row.addWidget(gen)
        row.addWidget(self.open_btn)
        row.addStretch(1)
        lay.addLayout(row)
        self.table = make_table(["Generated (UTC)", "File", "SHA-256"], stretch=1)
        self.table.doubleClicked.connect(lambda *_: self._open())
        lay.addWidget(self.table, 1)
        self.last_path: Path | None = None

    def refresh(self) -> None:
        rows = self.db.reports(self.project_id) if self.project_id else []
        fill_table(self.table, [[r["created_at"], Path(r["path"]).name, r["sha256"]] for r in rows],
                   ids=[r["path"] for r in rows])

    def generate(self) -> None:
        try:
            self.last_path = reports.generate(self.db, self.project_id)
        except Exception as exc:  # noqa: BLE001 - shown to the user
            error(self, "Report", f"The report could not be generated: {exc}")
            return
        self.refresh()
        self.table.selectRow(0)

    def _open(self) -> None:
        path = selected_id(self.table)
        if path:
            QDesktopServices.openUrl(QUrl.fromLocalFile(path))
