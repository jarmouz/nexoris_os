"""Lab page driven through the GUI (offscreen), backed by a fake engine."""

import json
import time

import pytest

pytest.importorskip("PySide6")
from PySide6.QtWidgets import QApplication, QInputDialog, QMessageBox  # noqa: E402

from nexoris_cc import lab as lab_mod  # noqa: E402
from tests.test_lab import FakeRunner, REPO_LAB  # noqa: E402


@pytest.fixture(scope="module")
def app():
    return QApplication.instance() or QApplication([])


@pytest.fixture(autouse=True)
def _engine_available(monkeypatch):
    # The build machine has no podman; pretend the chosen engine is installed so
    # the page enables its controls. The engine never runs real commands here.
    monkeypatch.setattr(lab_mod.shutil, "which", lambda name: f"/usr/bin/{name}")


def pump(app, until=lambda: False, seconds=10.0):
    end = time.time() + seconds
    while time.time() < end and not until():
        app.processEvents()
    app.processEvents()


def make_lab(replies=None, running=None):
    """A Lab whose engine never touches real containers."""
    table = dict(replies or {})
    if running is not None:
        table[("ps", "-a")] = lab_mod.Result(0, json.dumps(running), "")
    eng = lab_mod.Engine("podman", runner=FakeRunner(table))
    eng._cgroup_v2 = True
    apps = lab_mod.load_apps(REPO_LAB)
    return lab_mod.Lab(engine=eng, apps=apps, base=REPO_LAB)


def test_page_lists_all_apps(app, db):
    from nexoris_cc.ui.lab import LabPage
    page = LabPage(db, lab=make_lab(running=[]))
    labels = {page.app_list.item(i).text() for i in range(page.app_list.count())}
    assert {"OWASP Juice Shop", "OWASP WebGoat", "Damn Vulnerable Web Application (DVWA)",
            "Active Directory training lab"} <= labels


def test_buttons_reflect_absent_state(app, db):
    from nexoris_cc.ui.lab import LabPage
    page = LabPage(db, lab=make_lab(running=[]))
    page.app_list.setCurrentRow(0)
    pump(app, until=lambda: page.current is not None, seconds=2)
    # nothing deployed → stop/open/snapshot disabled, deploy enabled
    assert page.deploy_btn.isEnabled()
    assert not page.stop_btn.isEnabled()
    assert not page.open_btn.isEnabled()


def test_juice_shop_snapshot_button_disabled_when_running(app, db):
    from nexoris_cc.ui.lab import LabPage
    running = [{"Names": ["nxlab-juice-shop-app"], "State": "running",
                "Labels": {"org.nexoris.lab.app": "juice-shop", "org.nexoris.lab.service": "app"}}]
    page = LabPage(db, lab=make_lab(running=running))
    # select juice-shop
    for i in range(page.app_list.count()):
        if page.app_list.item(i).data(0x0100) == "juice-shop" or page.app_list.item(i).text() == "OWASP Juice Shop":
            page.app_list.setCurrentRow(i)
            break
    pump(app, until=lambda: page.current == "juice-shop", seconds=2)
    assert page.stop_btn.isEnabled()
    assert not page.snapshot_btn.isEnabled()        # Juice Shop: snapshots unsupported


def test_deploy_requires_confirmation(app, db, monkeypatch):
    from nexoris_cc.ui.lab import LabPage
    page = LabPage(db, lab=make_lab(running=[]))
    page.app_list.setCurrentRow(0)
    pump(app, until=lambda: page.current is not None, seconds=2)
    monkeypatch.setattr(QMessageBox, "warning",
                        staticmethod(lambda *a, **k: QMessageBox.Cancel))
    started = []
    monkeypatch.setattr(page, "_start", lambda *a, **k: started.append(a))
    page._deploy()
    assert not started                               # declining the warning cancels


def test_practice_project_created(app, db, monkeypatch):
    from nexoris_cc.ui.lab import LabPage
    page = LabPage(db, lab=make_lab(running=[]))
    # pick a web app (DVWA)
    for i in range(page.app_list.count()):
        if page.app_list.item(i).text().startswith("Damn"):
            page.app_list.setCurrentRow(i)
            break
    pump(app, until=lambda: page.current == "dvwa", seconds=2)
    monkeypatch.setattr(QMessageBox, "information", staticmethod(lambda *a, **k: QMessageBox.Ok))
    page._practice()
    names = [r["name"] for r in db.projects()]
    assert any("Lab practice" in n for n in names)
