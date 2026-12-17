"""Main window: branded sidebar navigation and lazily created pages."""

from __future__ import annotations

from typing import Callable

from PySide6.QtCore import Qt
from PySide6.QtGui import QIcon
from PySide6.QtWidgets import (
    QHBoxLayout, QLabel, QListWidget, QListWidgetItem, QMainWindow, QStackedWidget, QVBoxLayout, QWidget,
)

from nexoris_cc import APP_NAME, __version__, paths
from nexoris_cc.catalog import Catalog
from nexoris_cc.db import Database
from nexoris_cc.ui.dashboard import DashboardPage
from nexoris_cc.ui.lab import LabPage
from nexoris_cc.ui.settings import SettingsPage
from nexoris_cc.ui.learning import LearningPage
from nexoris_cc.ui.tools import ToolsPage
from nexoris_cc.ui.workspace import WorkspacePage

NAV = [
    ("dashboard", "Dashboard"),
    ("tools", "Tool Manager"),
    ("pentest", "Pentest"),
    ("redteam", "Red Team"),
    ("dfir", "DFIR"),
    ("osint", "OSINT"),
    ("lab", "Isolated Lab"),
    ("learn", "Learning Center"),
    ("settings", "Security"),
]


class MainWindow(QMainWindow):
    def __init__(self, catalog: Catalog, db: Database):
        super().__init__()
        self.catalog, self.db = catalog, db
        self.setWindowTitle(APP_NAME)
        self.setWindowIcon(QIcon.fromTheme("nexoris-control-center"))
        self.resize(1360, 860)
        self.setMinimumSize(1040, 680)

        factories: dict[str, Callable[[], QWidget]] = {
            "dashboard": lambda: DashboardPage(catalog, db),
            "tools": lambda: ToolsPage(catalog, db),
            "pentest": lambda: WorkspacePage("pentest", db),
            "redteam": lambda: WorkspacePage("redteam", db),
            "dfir": lambda: WorkspacePage("dfir", db),
            "osint": lambda: WorkspacePage("osint", db),
            "lab": lambda: LabPage(db, main_window=self),
            "learn": lambda: LearningPage(catalog),
            "settings": lambda: SettingsPage(db),
        }
        self._factories = factories
        self.pages: dict[str, QWidget] = {}

        central = QWidget()
        layout = QHBoxLayout(central)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(0)
        self.setCentralWidget(central)

        sidebar = QWidget()
        sidebar.setObjectName("Sidebar")
        sidebar.setFixedWidth(230)
        slay = QVBoxLayout(sidebar)
        slay.setContentsMargins(0, 22, 0, 16)
        brand = QLabel("NEXORIS")
        brand.setObjectName("Brand")
        brand.setAlignment(Qt.AlignCenter)
        sub = QLabel("CONTROL CENTER")
        sub.setObjectName("BrandSub")
        sub.setAlignment(Qt.AlignCenter)
        slay.addWidget(brand)
        slay.addWidget(sub)
        slay.addSpacing(18)
        self.nav = QListWidget()
        self.nav.setObjectName("Nav")
        for key, label in NAV:
            item = QListWidgetItem(label)
            item.setData(Qt.UserRole, key)
            icon = paths.nav_icon(key)
            if icon.is_file():
                item.setIcon(QIcon(str(icon)))
            self.nav.addItem(item)
        slay.addWidget(self.nav, 1)
        footer = QLabel(f"v{__version__} · Master the Cyber Domain")
        footer.setObjectName("BrandSub")
        footer.setAlignment(Qt.AlignCenter)
        slay.addWidget(footer)
        layout.addWidget(sidebar)

        self.stack = QStackedWidget()
        layout.addWidget(self.stack, 1)
        self.nav.currentRowChanged.connect(self._navigate)
        self.nav.setCurrentRow(0)

    def page(self, key: str) -> QWidget:
        if key not in self.pages:
            widget = self._factories[key]()
            self.pages[key] = widget
            self.stack.addWidget(widget)
        return self.pages[key]

    def _navigate(self, row: int) -> None:
        key = self.nav.item(row).data(Qt.UserRole)
        self.stack.setCurrentWidget(self.page(key))

    def show_page(self, key: str) -> None:
        for row in range(self.nav.count()):
            if self.nav.item(row).data(Qt.UserRole) == key:
                self.nav.setCurrentRow(row)
                return
        raise KeyError(key)
