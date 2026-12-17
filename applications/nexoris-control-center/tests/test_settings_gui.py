"""Settings/Security page driven through the GUI (offscreen); no privileged calls are made."""

import pytest

pytest.importorskip("PySide6")
from PySide6.QtWidgets import QApplication, QMessageBox  # noqa: E402


@pytest.fixture(scope="module")
def app():
    return QApplication.instance() or QApplication([])


def test_page_builds_and_reads_update_config(app, db, monkeypatch):
    import nexoris_cc.ui.settings as settings_mod
    monkeypatch.setattr(settings_mod.security, "auto_updates_enabled",
                        lambda *a, **k: (True, "update lists: daily, unattended upgrades: on"))
    page = settings_mod.SettingsPage(db)
    assert "on" in page.updates.status.text().lower()


def test_apply_updates_cards_from_output(app, db):
    from nexoris_cc.ui.settings import SettingsPage
    page = SettingsPage(db)
    page._apply("apparmor-status",
                '{"profiles": {"a": "enforce", "b": "complain"}, "processes": {"a": [1]}}', 0)
    assert "enforce" in page.aa.status.text()
    page._apply("integrity-check",
                "AIDE found NO differences between database and filesystem. Looks okay!!", 0)
    assert "No differences" in page.integrity.status.text()
    page._apply("audit-status", "enabled 1\nbacklog 0\n", 0)
    assert "enabled" in page.audit.status.text()


def test_rebuild_requires_confirmation(app, db, monkeypatch):
    from nexoris_cc.ui.settings import SettingsPage
    page = SettingsPage(db)
    monkeypatch.setattr(QMessageBox, "warning", staticmethod(lambda *a, **k: QMessageBox.Cancel))
    called = []
    monkeypatch.setattr(page, "_run", lambda action: called.append(action))
    page._rebuild_integrity()
    assert not called  # declining cancels the rebuild
