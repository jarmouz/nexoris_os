"""GUI smoke tests on the offscreen Qt platform."""

import time

import pytest

pytest.importorskip("PySide6")
from PySide6.QtCore import QThreadPool  # noqa: E402
from PySide6.QtWidgets import QApplication  # noqa: E402


@pytest.fixture(scope="module")
def app():
    from nexoris_cc.ui.theme import stylesheet
    a = QApplication.instance() or QApplication([])
    a.setStyleSheet(stylesheet())
    return a


def pump(app, seconds=1.0):
    end = time.time() + seconds
    while time.time() < end:
        app.processEvents()
        QThreadPool.globalInstance().waitForDone(20)
    app.processEvents()


@pytest.fixture
def window(app, catalog, db):
    from nexoris_cc.ui.main_window import NAV, MainWindow
    w = MainWindow(catalog, db)
    w.show()
    yield w
    w.close()


def test_all_pages_construct_and_navigate(app, window):
    from nexoris_cc.ui.main_window import NAV
    for key, _label in NAV:
        window.show_page(key)
        pump(app, 0.1)
        assert window.stack.currentWidget() is window.page(key)


def test_dashboard_shows_live_values(app, window):
    window.show_page("dashboard")
    page = window.page("dashboard")
    pump(app, 4.0)
    assert page.cpu.value.text().endswith("%")
    assert page.mem.value.text().endswith("%")
    assert page.ifaces.rowCount() >= 1
    assert "/" in page.tools_total.text()


def test_tool_manager_lists_filters_and_detects(app, window, catalog):
    window.show_page("tools")
    page = window.page("tools")
    pump(app, 2.0)
    assert page.table.rowCount() == len(catalog)
    assert len(page.status) == len(catalog)                      # background scan delivered
    page.search.setText("memory forensics")
    assert 0 < page.table.rowCount() < len(catalog)
    page.search.setText("")
    page.table.selectRow(0)
    pump(app, 0.1)
    assert page.current is not None
    assert page.current.name in page.info.toPlainText()


def test_favorites_roundtrip(app, window, db):
    window.show_page("tools")
    page = window.page("tools")
    pump(app, 0.5)
    page._cell_clicked(0, 0)
    assert len(db.favorites()) == 1
    page.cats.setCurrentRow(1)  # Favorites
    assert page.table.rowCount() == 1


def test_workspace_scope_check(app, window, db):
    pid = db.create_project("GUI test", "pentest", authorization_ref="T-1", authorized_by="QA")
    window.show_page("pentest")
    page = window.page("pentest")
    page.reload(select=pid)
    page.scope_input.setText("198.51.100.0/24")
    page._add_scope()
    assert page.scope_table.rowCount() == 1
    page.check_input.setText("198.51.100.7")
    page._check_target()
    assert "IN SCOPE" in page.check_result.text()
    page.check_input.setText("8.8.8.8")
    page._check_target()
    assert "OUT OF SCOPE" in page.check_result.text()


def test_tool_manager_update_check_and_details(app, window, catalog, monkeypatch):
    from nexoris_cc.toolstatus import ToolStatus
    from nexoris_cc.ui import tools as tools_ui
    from nexoris_cc.updates import UpdateInfo
    window.show_page("tools")
    page = window.page("tools")
    pump(app, 2.0)
    page.status = {t.id: ToolStatus(t.id in ("semgrep", "nmap"), "1.0") for t in catalog}
    monkeypatch.setattr(tools_ui, "check_all", lambda tools, statuses: {
        "semgrep": UpdateInfo("1.0", "1.1", True, "PyPI"), "nmap": UpdateInfo("1.0", "1.0", False, "APT cache")})
    page.check_updates()
    pump(app, 1.0)
    assert "1 update(s) available: Semgrep" in page.console.toPlainText()
    page.cats.setCurrentRow(3)  # Updates available
    assert page.table.rowCount() == 1 and "↑ 1.1" in page.table.item(0, 5).text()
    page.table.selectRow(0)
    pump(app, 1.0)
    text = page.info.toPlainText()
    assert "Latest version" in text and "update available: 1.1" in text
    assert "Provenance" in text and "PyPI project semgrep" in text
    assert "Dependencies" in text and "pipx" in text


def test_navigation_has_nexoris_icons(app, window):
    from nexoris_cc.ui.main_window import NAV
    for row, (key, _label) in enumerate(NAV):
        assert not window.nav.item(row).icon().isNull(), key
