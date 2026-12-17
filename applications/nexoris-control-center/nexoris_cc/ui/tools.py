"""Security Tool Manager: browse, search, install, update and remove catalog tools."""

from __future__ import annotations

import html

from PySide6.QtCore import QProcess, QProcessEnvironment, Qt, QUrl
from PySide6.QtGui import QColor, QDesktopServices
from PySide6.QtWidgets import (
    QAbstractItemView, QCheckBox, QComboBox, QHBoxLayout, QHeaderView, QLabel, QLineEdit,
    QListWidget, QListWidgetItem, QMessageBox, QPlainTextEdit, QPushButton, QSplitter,
    QTableWidget, QTableWidgetItem, QTextBrowser, QVBoxLayout, QWidget,
)

from nexoris_cc.actions import ActionUnavailable, build_command, command_env
from nexoris_cc.catalog import TIERS, Catalog, Tool
from nexoris_cc.db import Database
from nexoris_cc.toolstatus import ToolStatus, detect_all
from nexoris_cc.updates import UpdateInfo, check_all, dependencies, license_url, provenance
from nexoris_cc.ui.theme import RISK_COLORS, TOKENS
from nexoris_cc.ui.widgets import page_header, run_async

ALL, FAVORITES, INSTALLED, UPDATES = "__all__", "__fav__", "__installed__", "__updates__"
COLUMNS = ["", "Tool", "Tier", "Risk", "Install", "Status"]


class ToolsPage(QWidget):
    def __init__(self, catalog: Catalog, db: Database, parent: QWidget | None = None):
        super().__init__(parent)
        self.setObjectName("Page")
        self.catalog, self.db = catalog, db
        self.status: dict[str, ToolStatus] = {}
        self.updates: dict[str, UpdateInfo] = {}
        self.details: dict[str, tuple[str, str]] = {}
        self.favorites = db.favorites()
        self.current: Tool | None = None
        self.proc: QProcess | None = None
        self._pending: tuple[Tool, str] | None = None

        root = QVBoxLayout(self)
        root.setContentsMargins(28, 24, 28, 24)
        root.setSpacing(12)
        root.addWidget(page_header(
            "Security Tool Manager",
            f"{len(catalog)} curated tools. Nothing offensive is preinstalled: install what an engagement needs, "
            "from Debian first, isolated per-user installs second, containers third.",
        ))

        filters = QHBoxLayout()
        self.search = QLineEdit(placeholderText="Search tools, e.g. 'dns', 'kerberos', 'memory'…")
        self.search.textChanged.connect(self.render)
        self.tier = QComboBox()
        self.tier.addItem("All tiers", None)
        for t in TIERS:
            self.tier.addItem(t.capitalize(), t)
        self.tier.currentIndexChanged.connect(self.render)
        self.refresh_btn = QPushButton("Re-scan installed")
        self.refresh_btn.clicked.connect(self.refresh_status)
        filters.addWidget(self.search, 1)
        filters.addWidget(self.tier)
        self.updates_btn = QPushButton("Check for updates")
        self.updates_btn.setToolTip("Compare installed tools with the APT cache, PyPI, the Go module proxy, "
                                    "crates.io, GitHub releases and upstream git")
        self.updates_btn.clicked.connect(self.check_updates)
        filters.addWidget(self.refresh_btn)
        filters.addWidget(self.updates_btn)
        root.addLayout(filters)

        split = QSplitter(Qt.Horizontal)
        root.addWidget(split, 1)

        self.cats = QListWidget()
        self.cats.setObjectName("Categories")
        self.cats.setMaximumWidth(260)
        self.cats.setHorizontalScrollBarPolicy(Qt.ScrollBarAlwaysOff)
        self.cats.setWordWrap(True)
        for key, label in ((ALL, "All tools"), (FAVORITES, "★ Favorites"), (INSTALLED, "Installed"),
                           (UPDATES, "Updates available")):
            item = QListWidgetItem(label)
            item.setData(Qt.UserRole, key)
            self.cats.addItem(item)
        for cat in sorted(catalog.categories.values(), key=lambda c: c.name):
            item = QListWidgetItem(cat.name)
            item.setData(Qt.UserRole, cat.id)
            item.setToolTip(cat.description)
            self.cats.addItem(item)
        self.cats.setCurrentRow(0)
        self.cats.currentRowChanged.connect(self.render)
        split.addWidget(self.cats)

        self.table = QTableWidget(0, len(COLUMNS))
        self.table.setHorizontalHeaderLabels(COLUMNS)
        self.table.verticalHeader().setVisible(False)
        self.table.setEditTriggers(QAbstractItemView.NoEditTriggers)
        self.table.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.table.setSelectionMode(QAbstractItemView.SingleSelection)
        self.table.setAlternatingRowColors(True)
        header = self.table.horizontalHeader()
        header.setSectionResizeMode(QHeaderView.ResizeToContents)
        header.setSectionResizeMode(1, QHeaderView.Stretch)
        self.table.itemSelectionChanged.connect(self._selected)
        self.table.cellClicked.connect(self._cell_clicked)
        split.addWidget(self.table)

        detail = QWidget()
        dlay = QVBoxLayout(detail)
        dlay.setContentsMargins(0, 0, 0, 0)
        self.info = QTextBrowser()
        self.info.setOpenExternalLinks(True)
        self.info.document().setDefaultStyleSheet(f"a {{ color: {TOKENS['cyan']}; text-decoration: none; }}")
        dlay.addWidget(self.info, 3)
        buttons = QHBoxLayout()
        self.install_btn = QPushButton("Install")
        self.install_btn.setObjectName("Primary")
        self.update_btn = QPushButton("Update")
        self.remove_btn = QPushButton("Remove")
        self.remove_btn.setObjectName("Danger")
        self.docs_btn = QPushButton("Documentation")
        self.fav_box = QCheckBox("Favorite")
        for b, op in ((self.install_btn, "install"), (self.update_btn, "update"), (self.remove_btn, "remove")):
            b.clicked.connect(lambda _=False, op=op: self.run_operation(op))
            buttons.addWidget(b)
        self.docs_btn.clicked.connect(self._open_docs)
        self.fav_box.toggled.connect(self._toggle_fav)
        buttons.addWidget(self.docs_btn)
        buttons.addWidget(self.fav_box)
        dlay.addLayout(buttons)
        self.console = QPlainTextEdit(readOnly=True)
        self.console.setObjectName("Console")
        self.console.setMaximumBlockCount(5000)
        self.console.setPlaceholderText("Command output appears here.")
        dlay.addWidget(self.console, 2)
        split.addWidget(detail)
        split.setSizes([230, 700, 440])

        self._show_tool(None)
        self.render()
        self.refresh_status()

    # -- data -------------------------------------------------------------
    def refresh_status(self) -> None:
        self.refresh_btn.setEnabled(False)
        self.refresh_btn.setText("Scanning…")
        catalog = self.catalog

        def done(result):
            self.status = result
            self.refresh_btn.setEnabled(True)
            self.refresh_btn.setText("Re-scan installed")
            self.render()
            self._show_tool(self.current)

        def failed(msg):
            self.refresh_btn.setEnabled(True)
            self.refresh_btn.setText("Re-scan installed")
            self.console.appendPlainText(f"Status scan failed:\n{msg}")

        run_async(lambda: detect_all(catalog), done, failed)

    def check_updates(self) -> None:
        installed = [t for t in self.catalog if self.status.get(t.id, ToolStatus(False)).installed]
        if not installed:
            self.console.appendPlainText("No installed tools to check (scan first).")
            return
        self.updates_btn.setEnabled(False)
        self.updates_btn.setText("Checking…")
        statuses = dict(self.status)

        def done(result):
            self.updates = result
            self.updates_btn.setEnabled(True)
            self.updates_btn.setText("Check for updates")
            available = [self.catalog.get(k).name for k, u in result.items() if u.available]
            failed = [self.catalog.get(k).name for k, u in result.items() if u.error]
            self.console.appendPlainText(
                f"Update check: {len(result)} installed tool(s) checked; "
                f"{len(available)} update(s) available{': ' + ', '.join(available) if available else ''}"
                f"{'; check failed for ' + ', '.join(failed) if failed else ''}.")
            self.db.log("tool.update_check", "", checked=len(result), available=len(available), failed=len(failed))
            self.render()
            self._show_tool(self.current)

        def failed(msg):
            self.updates_btn.setEnabled(True)
            self.updates_btn.setText("Check for updates")
            self.console.appendPlainText(f"Update check failed:\n{msg}")

        run_async(lambda: check_all(installed, statuses), done, failed)

    def visible_tools(self) -> list[Tool]:
        item = self.cats.currentItem()
        key = item.data(Qt.UserRole) if item else ALL
        tiers = [self.tier.currentData()] if self.tier.currentData() else None
        category = None if key in (ALL, FAVORITES, INSTALLED, UPDATES) else key
        tools = self.catalog.search(self.search.text(), category=category, tiers=tiers)
        if key == FAVORITES:
            tools = [t for t in tools if t.id in self.favorites]
        elif key == INSTALLED:
            tools = [t for t in tools if self.status.get(t.id, ToolStatus(False)).installed]
        elif key == UPDATES:
            tools = [t for t in tools if self.updates.get(t.id) and self.updates[t.id].available]
        return tools

    def render(self) -> None:
        tools = self.visible_tools()
        selected = self.current.id if self.current else None
        self.table.blockSignals(True)
        self.table.setRowCount(len(tools))
        for row, tool in enumerate(tools):
            st = self.status.get(tool.id)
            star = QTableWidgetItem("★" if tool.id in self.favorites else "☆")
            star.setForeground(QColor(TOKENS["warn"] if tool.id in self.favorites else TOKENS["muted"]))
            star.setToolTip("Toggle favorite")
            name = QTableWidgetItem(tool.name)
            name.setData(Qt.UserRole, tool.id)
            name.setToolTip(tool.description)
            risk = QTableWidgetItem(tool.risk)
            risk.setForeground(QColor(RISK_COLORS[tool.risk]))
            upd = self.updates.get(tool.id)
            text = "…" if st is None else st.label
            if upd is not None and upd.available:
                text += f"  ↑ {upd.latest}"
            status = QTableWidgetItem(text)
            if st is not None and st.installed:
                status.setForeground(QColor(TOKENS["warn"] if upd is not None and upd.available else TOKENS["ok"]))
            if upd is not None:
                status.setToolTip(upd.label)
            name.setToolTip(f"{self.catalog.categories[tool.category].name}\n{tool.description}")
            cells = (star, name, QTableWidgetItem(tool.tier), risk, QTableWidgetItem(tool.method), status)
            for col, cell in enumerate(cells):
                self.table.setItem(row, col, cell)
            if tool.id == selected:
                self.table.selectRow(row)
        self.table.blockSignals(False)

    # -- selection & details ---------------------------------------------
    def _tool_at(self, row: int) -> Tool | None:
        item = self.table.item(row, 1)
        return self.catalog.get(item.data(Qt.UserRole)) if item else None

    def _selected(self) -> None:
        rows = self.table.selectionModel().selectedRows()
        self._show_tool(self._tool_at(rows[0].row()) if rows else None)

    def _cell_clicked(self, row: int, col: int) -> None:
        tool = self._tool_at(row)
        if tool and col == 0:
            self.db.set_favorite(tool.id, tool.id not in self.favorites)
            self.favorites = self.db.favorites()
            self.render()
            self._show_tool(tool)

    def _show_tool(self, tool: Tool | None) -> None:
        self.current = tool
        for b in (self.install_btn, self.update_btn, self.remove_btn, self.docs_btn, self.fav_box):
            b.setEnabled(tool is not None)
        if tool is None:
            self.info.setHtml(f"<p style='color:{TOKENS['muted']}'>Select a tool to see its details.</p>")
            return
        st = self.status.get(tool.id)
        installed = bool(st and st.installed)
        self.install_btn.setEnabled(not installed)
        self.update_btn.setEnabled(installed)
        self.remove_btn.setEnabled(installed)
        self.fav_box.blockSignals(True)
        self.fav_box.setChecked(tool.id in self.favorites)
        self.fav_box.blockSignals(False)

        try:
            cmd = build_command(tool, "install")
            how = f"<code>{cmd.display()}</code>" + (" <i>(privileged, via polkit)</i>" if cmd.privileged else "")
        except ActionUnavailable as exc:
            how = str(exc)
        cats = ", ".join(self.catalog.categories[c].name for c in (tool.category, *tool.also_in))
        upd = self.updates.get(tool.id)
        latest = "run “Check for updates”" if upd is None else (
            f"{upd.latest} — {upd.label} ({upd.source})" if upd.latest else upd.label)
        lic_url = license_url(tool.license)
        licence = f"<a href='{lic_url}'>{tool.license}</a>" if lic_url else tool.license
        details = self.details.get(tool.id)
        if details is None:
            self._load_details(tool)
            prov, deps = "Loading…", "Loading…"
        else:
            prov, deps = details
        rows = [
            ("Category", cats),
            ("Status", "Checking…" if st is None else f"{st.label} — {st.detail}"),
            ("Tier", tool.tier),
            ("Risk class", f"<span style='color:{RISK_COLORS[tool.risk]}'>{tool.risk}</span>"),
            ("Licence", licence),
            ("Maintenance", tool.maintenance),
            ("Install method", tool.method),
            ("Latest version", latest if st is not None and st.installed else "—"),
            ("Debian packages", ", ".join(tool.apt_packages) or "—"),
            ("Dependencies", html.escape(deps)),
            ("Provenance", html.escape(prov)),
            ("Install command", how),
            ("Homepage", f"<a href='{tool.homepage}'>{tool.homepage}</a>"),
            ("Source / provenance", f"<a href='{tool.source}'>{tool.source}</a>"),
        ]
        if tool.requires_hardware:
            rows.append(("Hardware", tool.requires_hardware))
        table = "".join(
            f"<tr><td style='color:{TOKENS['muted']}; padding:3px 12px 3px 0; vertical-align:top'>{k}</td>"
            f"<td style='padding:3px 0'>{v}</td></tr>" for k, v in rows
        )
        notes = f"<p style='color:{TOKENS['warn']}'>{tool.notes}</p>" if tool.notes else ""
        warn = ""
        if tool.needs_authorization_warning:
            warn = (f"<p style='color:{TOKENS['bad']}'>This tool can disrupt or compromise systems. "
                    "Use it only against targets in an authorised, written scope or in the isolated lab.</p>")
        self.info.setHtml(
            f"<h2 style='margin:0'>{tool.name}</h2><p>{tool.description}</p>{warn}{notes}<table>{table}</table>"
        )

    def _load_details(self, tool: Tool) -> None:
        def done(result):
            self.details[tool.id] = result
            if self.current is not None and self.current.id == tool.id:
                self._show_tool(tool)

        run_async(lambda: (provenance(tool), dependencies(tool)), done,
                  lambda msg: self.details.__setitem__(tool.id, ("unavailable", "unavailable")))

    def _open_docs(self) -> None:
        if self.current:
            QDesktopServices.openUrl(QUrl(self.current.docs))

    def _toggle_fav(self, checked: bool) -> None:
        if self.current:
            self.db.set_favorite(self.current.id, checked)
            self.favorites = self.db.favorites()
            self.render()

    # -- operations -------------------------------------------------------
    def run_operation(self, operation: str) -> None:
        tool = self.current
        if tool is None:
            return
        if self.proc is not None and self.proc.state() != QProcess.NotRunning:
            QMessageBox.information(self, "Busy", "Another operation is still running.")
            return
        try:
            cmd = build_command(tool, operation)
        except ActionUnavailable as exc:
            QMessageBox.information(self, f"{tool.name}: manual step", str(exc))
            self.db.log(f"tool.{operation}", tool.id, outcome="manual", reason=str(exc))
            return

        if operation == "install" and tool.needs_authorization_warning:
            answer = QMessageBox.warning(
                self, "Authorised use only",
                f"{tool.name} is classed as '{tool.risk}'. Using it against systems without written "
                "authorisation is illegal in most jurisdictions.\n\nConfirm that you will use it only "
                "for authorised assessments or in the isolated lab.",
                QMessageBox.Yes | QMessageBox.Cancel, QMessageBox.Cancel,
            )
            if answer != QMessageBox.Yes:
                return
            self.db.log("tool.authorization_ack", tool.id, risk=tool.risk)

        if operation == "remove":
            if QMessageBox.question(self, "Remove tool", f"Remove {tool.name}?\n\n{cmd.description}") != QMessageBox.Yes:
                return

        self.console.appendPlainText(f"$ {cmd.display()}\n# {cmd.description}")
        self._pending = (tool, operation)
        self.proc = QProcess(self)
        env = QProcessEnvironment()
        for k, v in command_env(cmd).items():
            env.insert(k, v)
        self.proc.setProcessEnvironment(env)
        self.proc.setProcessChannelMode(QProcess.MergedChannels)
        self.proc.readyReadStandardOutput.connect(self._read_output)
        self.proc.finished.connect(self._finished)
        self.proc.errorOccurred.connect(self._error)
        for b in (self.install_btn, self.update_btn, self.remove_btn):
            b.setEnabled(False)
        self.db.log(f"tool.{operation}.start", tool.id, argv=list(cmd.argv))
        self.proc.start(cmd.argv[0], list(cmd.argv[1:]))

    def _read_output(self) -> None:
        if self.proc:
            data = bytes(self.proc.readAllStandardOutput()).decode("utf-8", "replace")
            self.console.insertPlainText(data)
            self.console.ensureCursorVisible()

    def _error(self, error) -> None:
        if error == QProcess.FailedToStart and self._pending:
            tool, op = self._pending
            self.console.appendPlainText(f"! could not start: {self.proc.errorString() if self.proc else error}")
            self.db.log(f"tool.{op}", tool.id, outcome="failed", reason="failed to start")
            self._pending = None
            self._show_tool(self.current)

    def _finished(self, code: int, _status) -> None:
        if not self._pending:
            return
        tool, op = self._pending
        self._pending = None
        outcome = "ok" if code == 0 else ("refused" if code in (77, 126, 127) else "failed")
        self.console.appendPlainText(f"\n# exit code {code} ({outcome})\n")
        self.db.log(f"tool.{op}", tool.id, outcome=outcome, exit_code=code)
        self.details.pop(tool.id, None)
        self.updates.pop(tool.id, None)
        self.refresh_status()
