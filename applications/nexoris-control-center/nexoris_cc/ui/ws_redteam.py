"""Red Team workspace: Rules of Engagement and campaign planning with MITRE ATT&CK."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from html import escape
from pathlib import Path

from PySide6.QtCore import QDate, Qt
from PySide6.QtWidgets import (
    QComboBox, QDateEdit, QDialog, QDialogButtonBox, QFileDialog, QFormLayout, QHBoxLayout, QInputDialog, QLabel,
    QLineEdit, QListWidget, QListWidgetItem, QMessageBox, QPushButton, QSplitter, QVBoxLayout, QWidget,
)

from nexoris_cc import redteam
from nexoris_cc.db import Database
from nexoris_cc.ui.theme import TOKENS
from nexoris_cc.ui.widgets import Card
from nexoris_cc.ui.ws_common import ProjectTab, error, fill_table, html_status, make_table, muted, selected_id

STATUS_COLORS = {"planned": TOKENS["muted"], "executed": TOKENS["bad"], "detected": TOKENS["warn"],
                 "prevented": TOKENS["ok"], "skipped": TOKENS["muted"]}


class RoeDialog(QDialog):
    def __init__(self, parent: QWidget | None = None):
        super().__init__(parent)
        self.setWindowTitle("Rules of Engagement")
        self.setMinimumWidth(480)
        form = QFormLayout(self)
        self.document = QLineEdit()
        browse = QPushButton("Browse…")
        browse.clicked.connect(self._browse)
        row = QHBoxLayout()
        row.addWidget(self.document, 1)
        row.addWidget(browse)
        self.valid_from = QDateEdit(QDate.currentDate(), calendarPopup=True)
        self.valid_to = QDateEdit(QDate.currentDate().addDays(14), calendarPopup=True)
        self.contact = QLineEdit(placeholderText="Who to call to stop testing (name, phone)")
        self.restrictions = QLineEdit(placeholderText="e.g. no production domain controllers, no DoS")
        form.addRow("Signed document *", row)
        form.addRow("Valid from", self.valid_from)
        form.addRow("Valid to", self.valid_to)
        form.addRow("Emergency contact *", self.contact)
        form.addRow("Restrictions", self.restrictions)
        form.addRow(muted("The document is hashed and kept as evidence. Testing actions in this engagement are "
                          "only allowed on days covered by a recorded RoE."))
        buttons = QDialogButtonBox(QDialogButtonBox.Ok | QDialogButtonBox.Cancel)
        buttons.accepted.connect(self._accept)
        buttons.rejected.connect(self.reject)
        form.addRow(buttons)

    def _browse(self) -> None:
        path, _ = QFileDialog.getOpenFileName(self, "Signed Rules of Engagement", str(Path.home()))
        if path:
            self.document.setText(path)

    def _accept(self) -> None:
        if not Path(self.document.text()).is_file() or not self.contact.text().strip():
            error(self, "Rules of Engagement", "Choose the signed document and name an emergency contact.")
            return
        if self.valid_to.date() < self.valid_from.date():
            error(self, "Rules of Engagement", "The RoE ends before it starts.")
            return
        self.accept()


class RoeTab(ProjectTab):
    title = "Rules of Engagement"

    def __init__(self, db: Database, on_changed, parent: QWidget | None = None):
        super().__init__(db, parent)
        self.on_changed = on_changed
        lay = QVBoxLayout(self)
        lay.setContentsMargins(8, 8, 8, 8)
        self.state = QLabel()
        self.state.setTextFormat(Qt.RichText)
        lay.addWidget(self.state)
        add = QPushButton("Record Rules of Engagement…")
        add.setObjectName("Primary")
        add.clicked.connect(self._add)
        lay.addWidget(add, 0, Qt.AlignLeft)
        self.table = make_table(["Valid from", "Valid to", "Emergency contact", "Restrictions", "Document SHA-256"],
                                stretch=3)
        lay.addWidget(self.table, 1)

    def refresh(self) -> None:
        if self.project_id is None:
            self.table.setRowCount(0)
            return
        active = self.db.active_roe(self.project_id)
        self.state.setText(html_status(True, f"Valid today, until {escape(active['valid_to'])}. "
                                             f"Emergency contact: {escape(active['emergency_contact'])}")
                           if active else html_status(False, "No Rules of Engagement valid today: scans, plan exports "
                                                             "and Caldera imports are blocked."))
        rows = self.db.roe_documents(self.project_id)
        fill_table(self.table, [[r["valid_from"], r["valid_to"], r["emergency_contact"], r["restrictions"],
                                 r["document_sha256"]] for r in rows])

    def _add(self) -> None:
        dlg = RoeDialog(self)
        if dlg.exec() != QDialog.Accepted:
            return
        try:
            self.db.add_roe(self.project_id, Path(dlg.document.text()), dlg.valid_from.date().toString(Qt.ISODate),
                            dlg.valid_to.date().toString(Qt.ISODate), dlg.contact.text().strip(),
                            dlg.restrictions.text().strip())
        except (ValueError, OSError) as exc:
            error(self, "Rules of Engagement", str(exc))
            return
        self.on_changed()


class CampaignsTab(ProjectTab):
    title = "Campaigns"

    def __init__(self, db: Database, parent: QWidget | None = None):
        super().__init__(db, parent)
        self.kb = redteam.knowledge_base()
        lay = QVBoxLayout(self)
        lay.setContentsMargins(8, 8, 8, 8)
        top = QHBoxLayout()
        self.campaign = QComboBox()
        self.campaign.currentIndexChanged.connect(self._show_campaign)
        new = QPushButton("New campaign…")
        new.clicked.connect(self._new_campaign)
        self.campaign_status = QComboBox()
        self.campaign_status.addItems(list(Database.CAMPAIGN_STATUSES))
        self.campaign_status.activated.connect(self._set_campaign_status)
        top.addWidget(QLabel("Campaign"))
        top.addWidget(self.campaign, 1)
        top.addWidget(self.campaign_status)
        top.addWidget(new)
        lay.addLayout(top)

        split = QSplitter(Qt.Horizontal)
        # ATT&CK browser
        browser = Card(f"MITRE ATT&CK Enterprise {self.kb.version}")
        self.search = QLineEdit(placeholderText="Search technique ID or name…")
        self.search.textChanged.connect(self._search)
        self.tactic = QComboBox()
        self.tactic.addItem("All tactics", None)
        for t in self.kb.tactics:
            self.tactic.addItem(f"{t['id']} {t['name']}", t["shortname"])
        self.tactic.currentIndexChanged.connect(self._search)
        self.results = QListWidget()
        self.results.currentItemChanged.connect(self._describe)
        self.description = QLabel()
        self.description.setWordWrap(True)
        self.description.setTextFormat(Qt.RichText)
        self.description.setOpenExternalLinks(True)
        self.target = QLineEdit(placeholderText="Target host (must be in scope; optional)")
        add = QPushButton("Add to campaign")
        add.setObjectName("Primary")
        add.clicked.connect(self._add_technique)
        for w in (self.search, self.tactic, self.results, self.description, self.target, add):
            browser.body.addWidget(w, 1 if w is self.results else 0)
        split.addWidget(browser)

        # Campaign techniques
        right = QWidget()
        rl = QVBoxLayout(right)
        rl.setContentsMargins(0, 0, 0, 0)
        self.coverage = QLabel()
        self.coverage.setTextFormat(Qt.RichText)
        rl.addWidget(self.coverage)
        self.techniques = make_table(["Tactic", "Technique", "Target", "Outcome", "Atomic tests", "Source", "Notes"],
                                     stretch=1)
        self.techniques.itemSelectionChanged.connect(self._show_atomics)
        rl.addWidget(self.techniques, 2)
        row = QHBoxLayout()
        self.outcome = QComboBox()
        self.outcome.addItems(list(Database.TECHNIQUE_STATUSES))
        set_outcome = QPushButton("Set outcome")
        set_outcome.clicked.connect(self._set_outcome)
        note = QPushButton("Note…")
        note.clicked.connect(self._note)
        remove = QPushButton("Remove")
        remove.clicked.connect(self._remove)
        for w in (QLabel("Outcome"), self.outcome, set_outcome, note, remove):
            row.addWidget(w)
        row.addStretch(1)
        rl.addLayout(row)
        self.atomics_label = muted("")
        rl.addWidget(self.atomics_label)
        self.atomics = QListWidget()
        rl.addWidget(self.atomics, 1)
        row2 = QHBoxLayout()
        save_atomics = QPushButton("Save test selection")
        save_atomics.clicked.connect(self._save_atomics)
        plan = QPushButton("Export Atomic plan…")
        plan.clicked.connect(self._export_plan)
        layer = QPushButton("Export Navigator layer")
        layer.clicked.connect(self._export_layer)
        caldera = QPushButton("Import from Caldera…")
        caldera.clicked.connect(self._caldera)
        for w in (save_atomics, plan, layer, caldera):
            row2.addWidget(w)
        row2.addStretch(1)
        rl.addLayout(row2)
        split.addWidget(right)
        split.setSizes([420, 760])
        lay.addWidget(split, 1)
        lay.addWidget(muted(self.kb.notice))
        self._search()

    # campaigns
    def current_campaign(self) -> int | None:
        return self.campaign.currentData()

    def refresh(self) -> None:
        keep = self.current_campaign()
        self.campaign.blockSignals(True)
        self.campaign.clear()
        if self.project_id is not None:
            for c in self.db.campaigns(self.project_id):
                self.campaign.addItem(c["name"], c["id"])
                if c["id"] == keep:
                    self.campaign.setCurrentIndex(self.campaign.count() - 1)
        self.campaign.blockSignals(False)
        self._show_campaign()

    def _new_campaign(self) -> None:
        name, ok = QInputDialog.getText(self, "New campaign", "Campaign name:")
        if not ok or not name.strip():
            return
        objective, _ = QInputDialog.getMultiLineText(self, "Objective", "What should this campaign measure?")
        cid = self.db.create_campaign(self.project_id, name, objective)
        self.refresh()
        self.campaign.setCurrentIndex(self.campaign.findData(cid))

    def _set_campaign_status(self) -> None:
        if self.current_campaign():
            self.db.set_campaign_status(self.current_campaign(), self.campaign_status.currentText())

    def _show_campaign(self) -> None:
        cid = self.current_campaign()
        self.atomics.clear()
        if cid is None:
            self.techniques.setRowCount(0)
            self.coverage.setText("Create a campaign to plan techniques.")
            return
        c = self.db.campaign(cid)
        self.campaign_status.setCurrentText(c["status"])
        rows = self.db.techniques(cid)
        fill_table(self.techniques, [[self.kb.tactic_names.get(t["tactic"], t["tactic"]),
                                      f"{t['attack_id']} {t['technique_name']}", t["target"], t["status"],
                                      len(json.loads(t["atomic_tests_json"] or "[]")) or "", t["source"], t["notes"]]
                                     for t in rows], ids=[t["id"] for t in rows],
                   colors={3: lambda v: STATUS_COLORS.get(v)})
        executed = sum(t["status"] in ("executed", "detected", "prevented") for t in rows)
        caught = sum(t["status"] in ("detected", "prevented") for t in rows)
        tactics = len({t["tactic"] for t in rows})
        rate = f"{100 * caught // executed}%" if executed else "—"
        self.coverage.setText(f"<b>{len(rows)}</b> technique(s) across <b>{tactics}</b> tactic(s) · executed "
                              f"<b>{executed}</b> · detected or prevented <b>{caught}</b> · rate <b>{rate}</b>")

    # ATT&CK browser
    def _search(self) -> None:
        self.results.clear()
        for t in self.kb.search(self.search.text(), self.tactic.currentData()):
            item = QListWidgetItem(f"{t.id}  {t.full_name}")
            item.setData(Qt.UserRole, t.id)
            self.results.addItem(item)

    def _describe(self) -> None:
        item = self.results.currentItem()
        if item is None:
            self.description.clear()
            return
        t = self.kb.get(item.data(Qt.UserRole))
        tactics = ", ".join(self.kb.tactic_names.get(x, x) for x in t.tactics)
        self.description.setText(
            f"<b>{escape(t.id)} {escape(t.full_name)}</b><br><span style='color:{TOKENS['muted']}'>{escape(tactics)} · "
            f"{escape(', '.join(t.platforms))}</span><br>{escape(t.description[:420])}<br>"
            f"<a style='color:{TOKENS['cyan']}' href='{escape(t.url)}'>{escape(t.url)}</a>")

    def _add_technique(self) -> None:
        item = self.results.currentItem()
        cid = self.current_campaign()
        if item is None or cid is None:
            error(self, "Campaign", "Select a campaign and a technique.")
            return
        tid = item.data(Qt.UserRole)
        tactic = self.tactic.currentData()
        tech = self.kb.get(tid)
        if tactic not in tech.tactics:
            tactic = None
        try:
            added = redteam.add_planned_technique(self.db, cid, tid, self.target.text().strip(), tactic)
        except redteam.RedTeamError as exc:
            error(self, "Campaign", str(exc))
            return
        if added is None:
            error(self, "Campaign", "That technique is already planned for this target.")
        self._show_campaign()

    # technique rows
    def _selected_row(self):
        rid = selected_id(self.techniques)
        if rid is None:
            return None
        return self.db.conn.execute("SELECT * FROM campaign_techniques WHERE id = ?", (rid,)).fetchone()

    def _set_outcome(self) -> None:
        row = self._selected_row()
        if row is not None:
            self.db.update_technique(row["id"], status=self.outcome.currentText())
            self._show_campaign()

    def _note(self) -> None:
        row = self._selected_row()
        if row is None:
            return
        text, ok = QInputDialog.getMultiLineText(self, "Notes", "Observations (alerts, IDs, timing):", row["notes"])
        if ok:
            self.db.update_technique(row["id"], notes=text)
            self._show_campaign()

    def _remove(self) -> None:
        row = self._selected_row()
        if row is not None:
            self.db.remove_technique(row["id"])
            self._show_campaign()

    def _show_atomics(self) -> None:
        self.atomics.clear()
        row = self._selected_row()
        if row is None:
            return
        base = redteam.atomics_dir()
        if base is None:
            self.atomics_label.setText("Atomic Red Team is not installed (Tool Manager → Atomic Red Team).")
            return
        chosen = set(json.loads(row["atomic_tests_json"] or "[]"))
        tests = redteam.atomic_tests(row["attack_id"], base)
        self.atomics_label.setText(f"{len(tests)} Atomic Red Team test(s) for {row['attack_id']} — tick the ones to "
                                   "include in the execution plan:" if tests else
                                   f"No Atomic Red Team tests for {row['attack_id']}.")
        for a in tests:
            item = QListWidgetItem(f"#{a.number} {a.name}  [{', '.join(a.platforms)}; {a.executor}"
                                   f"{'; elevated' if a.elevation_required else ''}]")
            item.setData(Qt.UserRole, a.guid)
            item.setToolTip(a.description[:600] + ("\n\n" + a.command[:600] if a.command else ""))
            item.setFlags(item.flags() | Qt.ItemIsUserCheckable)
            item.setCheckState(Qt.Checked if a.guid in chosen else Qt.Unchecked)
            self.atomics.addItem(item)

    def _save_atomics(self) -> None:
        row = self._selected_row()
        if row is None:
            return
        guids = [self.atomics.item(i).data(Qt.UserRole) for i in range(self.atomics.count())
                 if self.atomics.item(i).checkState() == Qt.Checked]
        self.db.update_technique(row["id"], atomic_tests=guids)
        self._show_campaign()

    def _export_plan(self) -> None:
        cid = self.current_campaign()
        if cid is None:
            return
        try:
            out = redteam.export_atomic_plan(self.db, cid)
        except redteam.RedTeamError as exc:
            error(self, "Atomic plan", str(exc))
            return
        QMessageBox.information(self, "Atomic plan", f"Execution plan written to\n{out}\n\nRun it only on the "
                                "authorised hosts, then record each outcome here.")

    def _export_layer(self) -> None:
        cid = self.current_campaign()
        if cid is None:
            return
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        out = self.db.project_folder(self.project_id, "exports") / f"navigator-layer-campaign{cid}-{stamp}.json"
        out.write_text(json.dumps(redteam.navigator_layer(self.db, cid), indent=2))
        self.db.add_evidence(self.project_id, out, f"ATT&CK Navigator layer — {self.campaign.currentText()}",
                             kind="export")
        QMessageBox.information(self, "Navigator layer", f"Layer written to\n{out}\n\nOpen it in ATT&CK Navigator "
                                "(Open Existing Layer → Upload from local).")

    def _caldera(self) -> None:
        cid = self.current_campaign()
        if cid is None:
            return
        settings = redteam.load_caldera_settings() or redteam.CalderaSettings("http://127.0.0.1:8888", "")
        url, ok = QInputDialog.getText(self, "MITRE Caldera", "Caldera server URL:", text=settings.url)
        if not ok:
            return
        key, ok = QInputDialog.getText(self, "MITRE Caldera", "Red API key:", QLineEdit.Password, settings.api_key)
        if not ok:
            return
        try:
            base = redteam.check_caldera_url(url, self.db.scope(self.project_id))
            redteam.require_roe(self.db, self.project_id)
        except redteam.RedTeamError as exc:
            error(self, "Caldera", str(exc))
            return
        redteam.save_caldera_settings(redteam.CalderaSettings(base, key))
        client = redteam.CalderaClient(base, key)

        def got_operations(ops):
            if not ops:
                QMessageBox.information(self, "Caldera", "The server has no operations yet.")
                return
            labels = [f"{o.get('name', '?')} — {o.get('state', '')} ({o.get('id')})" for o in ops]
            choice, ok = QInputDialog.getItem(self, "Caldera", "Import the techniques of operation:", labels, 0, False)
            if not ok:
                return
            op_id = ops[labels.index(choice)]["id"]

            def imported(result):
                added, skipped = result
                self._show_campaign()
                QMessageBox.information(self, "Caldera", f"{added} technique(s) imported"
                                        + (f"; {skipped} link(s) on out-of-scope hosts ignored." if skipped else "."))
            self.in_background(lambda db: redteam.import_caldera_operation(db, cid, client, op_id), imported,
                               lambda m: error(self, "Caldera", m))

        self.in_background(lambda db: client.operations(), got_operations, lambda m: error(self, "Caldera", m))
