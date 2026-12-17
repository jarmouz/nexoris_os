"""DFIR workspace: analysis launchers and the case timeline."""

from __future__ import annotations

from pathlib import Path

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QComboBox, QFileDialog, QFormLayout, QHBoxLayout, QLabel, QLineEdit, QPushButton, QSpinBox, QVBoxLayout, QWidget,
)

from nexoris_cc import dfir
from nexoris_cc.db import Database
from nexoris_cc.ui.widgets import Card
from nexoris_cc.ui.ws_common import ProjectTab, console, error, fill_table, make_table, muted


class AnalysisTab(ProjectTab):
    title = "Analysis"

    def __init__(self, db: Database, parent: QWidget | None = None):
        super().__init__(db, parent)
        lay = QVBoxLayout(self)
        lay.setContentsMargins(8, 8, 8, 8)
        card = Card("Analyse an evidence item")
        form = QFormLayout()
        self.evidence = QComboBox()
        self.analysis = QComboBox()
        for a in dfir.ANALYSES:
            self.analysis.addItem(a.name, a.id)
        self.analysis.currentIndexChanged.connect(self._analysis_changed)
        self.offset = QSpinBox()
        self.offset.setRange(0, 2**31 - 1)
        self.offset.setToolTip("Start sector of the partition (from the mmls output)")
        self.plugin = QComboBox()
        self.plugin.addItems(list(dfir.VOLATILITY_PLUGINS))
        self.info = muted("")
        form.addRow("Evidence", self.evidence)
        form.addRow("Analysis", self.analysis)
        form.addRow("Sector offset", self.offset)
        form.addRow("Volatility plugin", self.plugin)
        card.body.addLayout(form)
        card.body.addWidget(self.info)
        row = QHBoxLayout()
        self.run_btn = QPushButton("Run analysis")
        self.run_btn.setObjectName("Primary")
        self.run_btn.clicked.connect(self.run)
        imp = QPushButton("Import timeline CSV…")
        imp.setToolTip("Sleuth Kit mactime -d -y CSV, Plaso psort dynamic CSV or l2tcsv")
        imp.clicked.connect(self._import_timeline)
        row.addWidget(self.run_btn)
        row.addWidget(imp)
        row.addStretch(1)
        card.body.addLayout(row)
        lay.addWidget(card)
        self.console = console()
        lay.addWidget(self.console, 1)
        lay.addWidget(muted("Analyses run as your user on the stored, verified copy. Each output is kept as evidence "
                            "and an 'analyzed' event is added to the source item's chain of custody."))
        self._analysis_changed()

    def _analysis_changed(self) -> None:
        a = dfir.ANALYSIS_BY_ID[self.analysis.currentData()]
        self.offset.setEnabled(a.takes_offset)
        self.plugin.setEnabled(a.takes_plugin)
        self.info.setText(f"{a.description} Tool: {a.tool_id}.")

    def refresh(self) -> None:
        self.evidence.clear()
        if self.project_id is None:
            return
        for e in self.db.evidence_items(self.project_id):
            if e["kind"] in ("file", "screenshot"):
                self.evidence.addItem(f"#{e['id']} {e['label']} ({e['size_bytes']:,} bytes)", e["id"])

    def run(self) -> None:
        eid = self.evidence.currentData()
        if eid is None:
            error(self, "Analysis", "Add the evidence item on the Evidence tab first.")
            return
        a = dfir.ANALYSIS_BY_ID[self.analysis.currentData()]
        try:
            prepared = dfir.prepare_analysis(self.db, eid, a.id, offset=self.offset.value() if a.takes_offset else None,
                                             plugin=self.plugin.currentText() if a.takes_plugin else None)
        except dfir.DfirError as exc:
            error(self, "Analysis", str(exc))
            return
        for cmd in prepared.commands:
            self.console.appendPlainText("$ " + " ".join(cmd))
        self.run_btn.setEnabled(False)

        def done(result):
            out_id, summary = result
            self.run_btn.setEnabled(True)
            self.console.appendPlainText(f"— {summary}")
            try:
                text = Path(self.db.evidence_item(out_id)["path"]).read_text(errors="replace")
            except OSError:
                text = ""
            self.console.appendPlainText(text[:20000] + ("\n… (truncated; full output in the evidence item)"
                                                         if len(text) > 20000 else ""))
            self._notify()

        def failed(message):
            self.run_btn.setEnabled(True)
            self.console.appendPlainText(f"— failed: {message}")

        self.in_background(lambda db: dfir.run_analysis(db, prepared), done, failed)

    def _import_timeline(self) -> None:
        path, _ = QFileDialog.getOpenFileName(self, "Import timeline", str(Path.home()), "CSV (*.csv);;All files (*)")
        if not path:
            return
        try:
            fmt, n = dfir.import_timeline(self.db, self.project_id, Path(path))
        except (dfir.DfirError, OSError, UnicodeError) as exc:
            error(self, "Timeline", str(exc))
            return
        self.console.appendPlainText(f"— {n} events imported from {Path(path).name} ({fmt})")
        self._notify()

    def _notify(self) -> None:
        page = self.parent()
        while page is not None and not hasattr(page, "refresh_tabs"):
            page = page.parent()
        if page is not None:
            page.refresh_tabs()


class TimelineTab(ProjectTab):
    title = "Timeline"

    def __init__(self, db: Database, parent: QWidget | None = None):
        super().__init__(db, parent)
        lay = QVBoxLayout(self)
        lay.setContentsMargins(8, 8, 8, 8)
        row = QHBoxLayout()
        self.search = QLineEdit(placeholderText="Filter: path, message or source…")
        self.search.returnPressed.connect(self.refresh)
        go = QPushButton("Filter")
        go.clicked.connect(self.refresh)
        self.count = QLabel()
        row.addWidget(self.search, 1)
        row.addWidget(go)
        row.addWidget(self.count)
        lay.addLayout(row)
        self.table = make_table(["Time (UTC)", "Type", "Source", "Event", "Artifact"], stretch=3)
        lay.addWidget(self.table, 1)

    def refresh(self) -> None:
        if self.project_id is None:
            self.table.setRowCount(0)
            return
        rows = self.db.timeline(self.project_id, self.search.text().strip(), limit=5000)
        total = self.db.timeline_count(self.project_id)
        fill_table(self.table, [[e["ts"], e["kind"], e["source"], e["description"], e["artifact"]] for e in rows])
        self.count.setText(f"{len(rows)} shown of {total}" + (" (first 5000)" if len(rows) == 5000 else ""))
        self.count.setAlignment(Qt.AlignRight)
