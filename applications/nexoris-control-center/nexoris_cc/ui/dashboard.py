"""Dashboard: live system, network and security posture overview."""

from __future__ import annotations

from collections import Counter

from PySide6.QtCore import QTimer
from PySide6.QtWidgets import (
    QAbstractItemView, QGridLayout, QHBoxLayout, QHeaderView, QLabel, QListWidget, QPushButton,
    QScrollArea, QTableWidget, QTableWidgetItem, QVBoxLayout, QWidget,
)

from nexoris_cc import sysinfo
from nexoris_cc.catalog import Catalog
from nexoris_cc.db import Database
from nexoris_cc.toolstatus import detect_all
from nexoris_cc.ui.widgets import Card, MetricCard, StatusTile, page_header, run_async

FAST_REFRESH_MS = 5_000
SLOW_REFRESH_MS = 300_000  # apt and tool detection


class DashboardPage(QWidget):
    def __init__(self, catalog: Catalog, db: Database, parent: QWidget | None = None):
        super().__init__(parent)
        self.setObjectName("Page")
        self.catalog, self.db = catalog, db
        self._busy = False
        self._last_updates = sysinfo.Status(None, "Checking…")

        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QScrollArea.NoFrame)
        outer.addWidget(scroll)
        content = QWidget()
        content.setObjectName("Page")
        scroll.setWidget(content)
        root = QVBoxLayout(content)
        root.setContentsMargins(28, 24, 28, 24)
        root.setSpacing(16)

        head = QHBoxLayout()
        self.header = page_header("Dashboard", "Live state of this system. Values refresh every 5 seconds.")
        head.addWidget(self.header, 1)
        refresh = QPushButton("Refresh now")
        refresh.clicked.connect(lambda: self.refresh(slow=True))
        head.addWidget(refresh)
        root.addLayout(head)

        self.identity = QLabel("…")
        self.identity.setObjectName("Muted")
        root.addWidget(self.identity)

        metrics = QGridLayout()
        metrics.setSpacing(14)
        self.cpu, self.mem, self.disk, self.net = (MetricCard(t) for t in ("CPU", "Memory", "Storage", "Network"))
        for i, card in enumerate((self.cpu, self.mem, self.disk, self.net)):
            metrics.addWidget(card, 0, i)
        root.addLayout(metrics)

        status = QGridLayout()
        status.setSpacing(14)
        self.firewall, self.apparmor, self.vpn, self.updates, self.health = (
            StatusTile(t) for t in ("Firewall", "AppArmor", "VPN", "Updates", "System health")
        )
        for i, tile in enumerate((self.firewall, self.apparmor, self.vpn, self.updates, self.health)):
            status.addWidget(tile, 0, i)
        root.addLayout(status)

        lower = QGridLayout()
        lower.setSpacing(14)
        iface_card = Card("Network interfaces")
        self.ifaces = QTableWidget(0, 4)
        self.ifaces.setHorizontalHeaderLabels(["Interface", "Type", "State", "Addresses"])
        self._setup_table(self.ifaces)
        iface_card.body.addWidget(self.ifaces)
        self.conns = QLabel("…")
        self.conns.setObjectName("Muted")
        self.conns.setWordWrap(True)
        iface_card.body.addWidget(self.conns)
        lower.addWidget(iface_card, 0, 0, 2, 1)

        tools_card = Card("Installed security tools")
        self.tools_total = QLabel("…")
        self.tools_total.setObjectName("CardValue")
        tools_card.body.addWidget(self.tools_total)
        self.tools_by_cat = QLabel("")
        self.tools_by_cat.setObjectName("Muted")
        self.tools_by_cat.setWordWrap(True)
        tools_card.body.addWidget(self.tools_by_cat)
        lower.addWidget(tools_card, 0, 1)

        activity_card = Card("Recent activity")
        self.activity = QListWidget()
        self.activity.setMinimumHeight(150)
        activity_card.body.addWidget(self.activity)
        lower.addWidget(activity_card, 1, 1)
        lower.setColumnStretch(0, 3)
        lower.setColumnStretch(1, 2)
        root.addLayout(lower)
        root.addStretch(1)

        self.fast_timer = QTimer(self, interval=FAST_REFRESH_MS, timeout=lambda: self.refresh(slow=False))
        self.slow_timer = QTimer(self, interval=SLOW_REFRESH_MS, timeout=lambda: self.refresh(slow=True))
        self.fast_timer.start()
        self.slow_timer.start()
        QTimer.singleShot(0, self, lambda: self.refresh(slow=True))  # cancelled if the page is destroyed

    @staticmethod
    def _setup_table(table: QTableWidget) -> None:
        table.verticalHeader().setVisible(False)
        table.setEditTriggers(QAbstractItemView.NoEditTriggers)
        table.setSelectionMode(QAbstractItemView.NoSelection)
        table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeToContents)
        table.horizontalHeader().setStretchLastSection(True)
        table.setMinimumHeight(180)

    # -- data -------------------------------------------------------------
    def refresh(self, slow: bool) -> None:
        if self._busy:
            return
        self._busy = True
        catalog = self.catalog

        def collect():
            snap = sysinfo.snapshot(include_slow=slow)
            tools = detect_all(catalog) if slow else None
            return snap, tools

        run_async(collect, self._apply, self._failed)
        self._render_activity()

    def _failed(self, message: str) -> None:
        self._busy = False
        self.health.set(None, "Collection error", message.splitlines()[-1])

    def _apply(self, result) -> None:
        self._busy = False
        snap, tools = result
        hb = sysinfo.human_bytes
        self.identity.setText(
            f"{snap.hostname}  ·  {snap.os_name}  ·  kernel {snap.kernel}  ·  up {sysinfo.human_duration(snap.uptime_s)}"
        )
        load = " / ".join(f"{x:.2f}" for x in snap.load_avg)
        self.cpu.set(f"{snap.cpu_percent:.0f}%", snap.cpu_percent, f"{snap.cpu_count} logical CPUs · load {load}")
        self.mem.set(f"{snap.mem_percent:.0f}%", snap.mem_percent,
                     f"{hb(snap.mem_used)} of {hb(snap.mem_total)} · swap {snap.swap_percent:.0f}%")
        if snap.disks:
            main = max(snap.disks, key=lambda d: d[1])
            others = len(snap.disks) - 1
            self.disk.set(f"{main[3]:.0f}%", main[3],
                          f"{main[0]}: {hb(main[2])} of {hb(main[1])}" + (f" · +{others} more" if others else ""))
        up = [i for i in snap.interfaces if i.is_up and i.kind != "loopback"]
        rx = sum(i.bytes_recv for i in up)
        tx = sum(i.bytes_sent for i in up)
        self.net.set(f"{len(up)} up", None, f"received {hb(rx)} · sent {hb(tx)}")

        self.firewall.set(snap.firewall.ok, snap.firewall.label, snap.firewall.detail)
        self.apparmor.set(snap.apparmor.ok, snap.apparmor.label, snap.apparmor.detail)
        self.vpn.set(snap.vpn.ok if snap.vpn.ok else None, snap.vpn.label, snap.vpn.detail)
        if snap.updates.label != "Not checked":
            self._last_updates = snap.updates
        self.updates.set(self._last_updates.ok, self._last_updates.label, self._last_updates.detail)
        if snap.warnings:
            self.health.set(False, f"{len(snap.warnings)} warning(s)", "; ".join(snap.warnings))
        else:
            self.health.set(snap.failed_units.ok, "Healthy" if snap.failed_units.ok else snap.failed_units.label,
                            snap.failed_units.detail or "no warnings")

        self.ifaces.setRowCount(len(snap.interfaces))
        for row, iface in enumerate(snap.interfaces):
            values = (iface.name, iface.kind, "up" if iface.is_up else "down", ", ".join(iface.addresses) or "—")
            for col, value in enumerate(values):
                self.ifaces.setItem(row, col, QTableWidgetItem(value))
        if snap.connections.get("unavailable") == -1:
            self.conns.setText("Active connections: not readable without privileges.")
        else:
            parts = ", ".join(f"{v} {k.lower().replace('_', ' ')}" for k, v in sorted(snap.connections.items()))
            self.conns.setText(f"Active connections (IPv4/IPv6): {parts or 'none'}")

        if tools is not None:
            installed = [self.catalog.tools[tid] for tid, st in tools.items() if st.installed]
            self.tools_total.setText(f"{len(installed)} / {len(self.catalog)}")
            by_cat = Counter(t.category for t in installed)
            self.tools_by_cat.setText(
                "\n".join(f"{self.catalog.categories[c].name}: {n}" for c, n in by_cat.most_common()) or
                "No catalog tools installed yet. Open the Tool Manager to add some."
            )

    def _render_activity(self) -> None:
        self.activity.clear()
        rows = self.db.recent_activity(15)
        if not rows:
            self.activity.addItem("No activity recorded yet.")
        for r in rows:
            ts = r["ts"].replace("T", " ")[:16]
            mark = "" if r["outcome"] == "ok" else f"  [{r['outcome']}]"
            self.activity.addItem(f"{ts}  {r['action']}  {r['target']}{mark}")
