"""Workspace tabs driven through the GUI (offscreen), with real tools where available."""

import functools
import shutil
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

pytest.importorskip("PySide6")
from PySide6.QtCore import QThreadPool  # noqa: E402
from PySide6.QtWidgets import QApplication, QMessageBox  # noqa: E402


@pytest.fixture(scope="module")
def app():
    return QApplication.instance() or QApplication([])


@pytest.fixture
def messages(monkeypatch):
    """Record message boxes instead of blocking on them."""
    seen = []
    for name in ("warning", "information", "critical"):
        monkeypatch.setattr(QMessageBox, name, staticmethod(
            lambda _p, title, text, *a, _n=name, **k: seen.append((_n, title, text)) or QMessageBox.Ok))
    return seen


def pump(app, until=lambda: False, seconds=30.0):
    end = time.time() + seconds
    while time.time() < end and not until():
        app.processEvents()
        QThreadPool.globalInstance().waitForDone(20)
    app.processEvents()


def page_for(kind, db):
    from nexoris_cc.ui.workspace import WorkspacePage
    p = WorkspacePage(kind, db)
    p.resize(1400, 900)
    p.show()
    return p


class _Hello(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"hello")

    def log_message(self, *a):
        pass


@pytest.mark.skipif(shutil.which("nmap") is None, reason="nmap not installed")
def test_pentest_engagement_through_the_gui(app, db, messages, tmp_path):
    from nexoris_cc.ui.ws_pentest import ScansTab
    from nexoris_cc.ui.ws_shared import AssetsTab, FindingsTab, ReportTab
    srv = HTTPServer(("127.0.0.1", 0), _Hello)
    port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    pid = db.create_project("GUI engagement", "pentest", client="Lab", authorization_ref="LAB-7",
                            authorized_by="QA lead")
    page = page_for("pentest", db)
    page.reload(select=pid)
    page.scope_input.setText("127.0.0.1")
    page._add_scope()

    scans_tab = page.tab(ScansTab)
    # Out of scope: refused before anything runs.
    scans_tab.targets.setPlainText("192.0.2.5")
    assert scans_tab.launch(confirm=False) is False
    assert messages[-1][1] == "Scan refused" and "not in the authorised scope" in messages[-1][2]
    assert db.scan_runs(pid) == []

    scans_tab.targets.setPlainText("127.0.0.1")
    scans_tab.profile.setCurrentIndex(scans_tab.profile.findData("nmap-top"))
    try:
        # Keep the test fast: scan only the test port. The launch path is otherwise the real one.
        import nexoris_cc.scans as scans
        orig = scans.prepare

        def one_port(*a, **k):
            p = orig(*a, **k)
            i = p.argv.index("--top-ports")
            p.argv[i:i + 2] = ["-p", str(port)]
            return p
        scans_tab_prepare = one_port
        import nexoris_cc.ui.ws_pentest as wp
        wp.scans.prepare = scans_tab_prepare
        try:
            assert scans_tab.launch(confirm=False) is True
            pump(app, until=lambda: scans_tab.prepared is None, seconds=300)
        finally:
            wp.scans.prepare = orig
    finally:
        srv.shutdown()
    run = db.scan_runs(pid)[0]
    assert run["status"] == "finished", scans_tab.console.toPlainText()
    assert scans_tab.runs.rowCount() == 1 and scans_tab.runs.item(0, 4).text() == "finished"

    assets = page.tab(AssetsTab)
    assert assets.assets.rowCount() == 1 and assets.assets.item(0, 0).text() == "127.0.0.1"
    assets.assets.selectRow(0)
    assert assets.services.rowCount() == 1 and assets.services.item(0, 0).text() == str(port)

    db.add_finding(pid, "Directory listing enabled", severity="medium", description="Index of / exposed.",
                   remediation="Disable autoindex.")
    page.refresh_tabs()
    findings = page.tab(FindingsTab)
    assert findings.table.rowCount() == 1

    report = page.tab(ReportTab)
    report.generate()
    assert report.last_path is not None and report.last_path.read_bytes()[:5] == b"%PDF-"
    assert report.table.rowCount() == 1
    if shutil.which("pdftotext"):
        import subprocess
        text = subprocess.run(["pdftotext", str(report.last_path), "-"], capture_output=True, text=True).stdout
        assert "GUI engagement" in text and "Directory listing enabled" in text and "LAB-7" in text
    page.close()


def test_redteam_requires_roe_then_plans_attack_techniques(app, db, messages, tmp_path):
    from nexoris_cc.ui.ws_redteam import CampaignsTab, RoeTab
    pid = db.create_project("Purple team Q4", "redteam", authorization_ref="RT-9", authorized_by="CISO")
    page = page_for("redteam", db)
    page.reload(select=pid)
    page.scope_input.setText("10.20.0.0/24")
    page._add_scope()
    camp = page.tab(CampaignsTab)
    cid = db.create_campaign(pid, "Discovery", "Measure detection of discovery")
    camp.refresh()
    camp.search.setText("T1082")
    pump(app, seconds=0.2)
    camp.results.setCurrentRow(0)
    assert "System Information Discovery" in camp.description.text()
    camp.target.setText("10.99.0.1")                         # outside the scope
    camp._add_technique()
    assert "not in the authorised scope" in messages[-1][2] and db.techniques(cid) == []
    camp.target.setText("10.20.0.15")
    camp._add_technique()                                    # planning is allowed before the RoE is signed
    assert len(db.techniques(cid)) == 1
    camp._export_plan()                                      # ... producing an execution plan is not
    assert messages[-1][1] == "Atomic plan" and "Rules of Engagement" in messages[-1][2]

    roe = tmp_path / "roe.pdf"
    roe.write_bytes(b"%PDF-1.4 signed rules of engagement")
    db.add_roe(pid, roe, "2026-01-01", "2027-12-31", emergency_contact="SOC +1 555 0100")
    page.tab(RoeTab).refresh()
    assert page.tab(RoeTab).table.rowCount() == 1
    rows = db.techniques(cid)
    assert [(r["attack_id"], r["target"], r["status"]) for r in rows] == [("T1082", "10.20.0.15", "planned")]
    camp.techniques.selectRow(0)
    camp.outcome.setCurrentText("detected")
    camp._set_outcome()
    assert db.techniques(cid)[0]["status"] == "detected"
    assert "rate <b>100%</b>" in camp.coverage.text()
    page.close()


def test_redteam_roe_tab_has_table(app, db):
    from nexoris_cc.ui.ws_redteam import RoeTab
    assert hasattr(RoeTab(db, lambda: None), "table")


@pytest.mark.skipif(shutil.which("mmls") is None, reason="sleuthkit not installed")
def test_dfir_evidence_and_analysis_tabs(app, db, messages, tmp_path):
    from nexoris_cc.ui.ws_dfir import AnalysisTab
    from nexoris_cc.ui.ws_shared import EvidenceTab
    pid = db.create_project("Case 2026-014", "dfir", authorization_ref="IR-14", authorized_by="Legal")
    from test_dfir import MKFS, make_disk_image
    if not MKFS:
        pytest.skip("e2fsprogs/sfdisk not installed")
    image = make_disk_image(tmp_path)
    eid = db.add_evidence(pid, image, "USB stick image", collected_by="analyst", location="Locker 3")
    page = page_for("dfir", db)
    page.reload(select=pid)
    ev = page.tab(EvidenceTab)
    assert ev.table.rowCount() == 1
    ev._verify_all()
    pump(app, until=lambda: messages, seconds=20)
    assert "all hashes and custody chains are intact" in messages[-1][2]
    assert ev.table.item(0, 6).text() == "verified"

    an = page.tab(AnalysisTab)
    assert an.evidence.currentData() == eid
    an.analysis.setCurrentIndex(an.analysis.findData("mmls"))
    an.run()
    pump(app, until=lambda: an.run_btn.isEnabled(), seconds=60)
    out = an.console.toPlainText()
    assert "failed" not in out, out
    assert "Linux (0x83)" in out and "0000002048" in out          # the ext4 partition found by mmls
    actions = [c["action"] for c in db.custody_chain(eid)]
    assert actions == ["acquired", "analyzed"]
    assert db.verify_custody_chain(eid)[0]
    page.close()


def test_osint_collection_tab(app, db, messages, monkeypatch):
    pytest.importorskip("dns")
    from test_osint import _serve_dns  # local authoritative test server
    import socket
    from nexoris_cc import osint
    from nexoris_cc.ui.ws_osint import CollectTab
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("127.0.0.1", 0))
    threading.Thread(target=_serve_dns, args=(sock,), daemon=True).start()
    monkeypatch.setattr(osint, "collect_dns", functools.partial(osint.collect_dns, nameserver="127.0.0.1",
                                                                port=sock.getsockname()[1]))
    pid = db.create_project("ACME exposure", "osint", authorization_ref="OS-1", authorized_by="Legal")
    db.add_scope(pid, "acme.test")
    page = page_for("osint", db)
    page.reload(select=pid)
    tab = page.tab(CollectTab)
    tab.domain.setText("other.example")
    tab.collect("dns")
    pump(app, until=lambda: tab.dns_btn.isEnabled(), seconds=20)
    assert "scope" in tab.log.toPlainText().lower() and tab.table.rowCount() == 0
    tab.domain.setText("acme.test")
    tab.collect("dns")
    pump(app, until=lambda: tab.dns_btn.isEnabled(), seconds=20)
    sock.close()
    assert "dns: 8 new result(s)" in tab.log.toPlainText(), tab.log.toPlainText()
    assert tab.table.rowCount() == 8
    tab._export()
    assert messages[-1][1] == "Export"
    page.close()


def test_tab_labels_show_ampersands(app, db):
    page = page_for("dfir", db)
    labels = [page.tabs.tabText(i) for i in range(page.tabs.count())]
    assert "Evidence && custody" in labels          # renders as "Evidence & custody"
    page.close()
