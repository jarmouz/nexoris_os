"""OSINT workspace: passive collection for in-scope domains."""

from __future__ import annotations

from PySide6.QtCore import Qt
from PySide6.QtWidgets import QHBoxLayout, QLabel, QLineEdit, QMessageBox, QPushButton, QVBoxLayout, QWidget

from nexoris_cc import osint
from nexoris_cc.db import Database
from nexoris_cc.ui.theme import TOKENS
from nexoris_cc.ui.widgets import Card
from nexoris_cc.ui.ws_common import ProjectTab, console, fill_table, make_table, muted


class CollectTab(ProjectTab):
    title = "Collection"

    def __init__(self, db: Database, parent: QWidget | None = None):
        super().__init__(db, parent)
        lay = QVBoxLayout(self)
        lay.setContentsMargins(8, 8, 8, 8)
        card = Card("Passive collection")
        card.body.addWidget(muted("Lawful, passive sources only: public DNS, public certificate-transparency logs and "
                                  "subfinder's passive sources. Collection starts only for a domain in this "
                                  "investigation's scope; everything is logged."))
        row = QHBoxLayout()
        self.domain = QLineEdit(placeholderText="Domain in scope, e.g. example.com")
        self.dns_btn = QPushButton("DNS records")
        self.ct_btn = QPushButton("Certificate transparency")
        self.sf_btn = QPushButton("Subdomains (subfinder)")
        self.dns_btn.clicked.connect(lambda: self.collect("dns"))
        self.ct_btn.clicked.connect(lambda: self.collect("ct"))
        self.sf_btn.clicked.connect(lambda: self.collect("subfinder"))
        row.addWidget(self.domain, 1)
        for b in (self.dns_btn, self.ct_btn, self.sf_btn):
            row.addWidget(b)
        card.body.addLayout(row)
        lay.addWidget(card)
        self.log = console()
        self.log.setMaximumHeight(110)
        lay.addWidget(self.log)
        row2 = QHBoxLayout()
        self.count = QLabel()
        self.count.setTextFormat(Qt.RichText)
        promote = QPushButton("Add in-scope hostnames to assets")
        promote.clicked.connect(self._promote)
        export = QPushButton("Export JSON + CSV")
        export.clicked.connect(self._export)
        row2.addWidget(self.count, 1)
        row2.addWidget(promote)
        row2.addWidget(export)
        lay.addLayout(row2)
        self.table = make_table(["Type", "Value", "In scope", "Source", "Query", "Collected (UTC)"], stretch=1)
        lay.addWidget(self.table, 1)

    def refresh(self) -> None:
        if self.project_id is None:
            self.table.setRowCount(0)
            return
        rows = self.db.osint_results(self.project_id)
        fill_table(self.table, [[r["result_type"], r["value"], "yes" if r["in_scope"] else "no", r["source"],
                                 r["query"], r["collected_at"]] for r in rows],
                   colors={2: lambda v: TOKENS["ok"] if v == "yes" else TOKENS["warn"]})
        outside = sum(1 for r in rows if not r["in_scope"])
        self.count.setText(f"<b>{len(rows)}</b> result(s)" + (f" · <span style='color:{TOKENS['warn']}'>{outside} "
                                                              "outside the scope (not investigated further)</span>"
                                                              if outside else ""))

    def collect(self, source: str) -> None:
        domain = self.domain.text().strip()
        if not domain:
            return
        pid = self.project_id
        jobs = {"dns": lambda db: osint.collect_dns(db, pid, domain),
                "ct": lambda db: osint.collect_ct(db, pid, domain),
                "subfinder": lambda db: osint.run_subfinder(db, pid, domain)}
        for b in (self.dns_btn, self.ct_btn, self.sf_btn):
            b.setEnabled(False)
        self.log.appendPlainText(f"{source}: collecting for {domain}…")

        def finish(message):
            for b in (self.dns_btn, self.ct_btn, self.sf_btn):
                b.setEnabled(True)
            self.log.appendPlainText(message)
            self.refresh()

        self.in_background(jobs[source], lambda n: finish(f"{source}: {n} new result(s)"),
                           lambda m: finish(f"{source}: {m}"))

    def _promote(self) -> None:
        n = osint.promote_hostnames(self.db, self.project_id)
        QMessageBox.information(self, "Assets", f"{n} in-scope hostname(s) recorded as assets.")

    def _export(self) -> None:
        js, cs = osint.export_results(self.db, self.project_id)
        QMessageBox.information(self, "Export", f"Written and recorded as evidence:\n{js}\n{cs}")
