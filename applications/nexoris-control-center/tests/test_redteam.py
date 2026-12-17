import json
import threading
from datetime import date
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest

from nexoris_cc import redteam
from nexoris_cc.redteam import RedTeamError

ATOMICS = Path(__file__).parent / "fixtures" / "atomics"      # real Atomic Red Team files (MIT, see LICENSE.txt)
TODAY = date(2026, 6, 10)


@pytest.fixture
def engagement(db, tmp_path):
    pid = db.create_project("Op Nightjar", "redteam", authorization_ref="RT-7", authorized_by="CISO",
                            start_date="2026-06-01", end_date="2026-06-30")
    db.add_scope(pid, "10.50.0.0/24")
    db.add_scope(pid, "10.50.0.99", in_scope=False)
    cid = db.create_campaign(pid, "Discovery and execution", "Measure EDR detection of discovery")
    return pid, cid


def add_roe(db, pid, tmp_path, start="2026-06-01", end="2026-06-30"):
    doc = tmp_path / "roe.pdf"
    doc.write_bytes(b"%PDF signed RoE")
    db.add_roe(pid, doc, start, end, emergency_contact="SOC +1 555 0100", restrictions="No production DCs")


def test_knowledge_base():
    kb = redteam.knowledge_base()
    assert kb.version == "20.1" and len(kb.tactics) == 15 and len(kb.techniques) > 600
    ps = kb.get("t1059.001")
    assert ps.full_name == "Command and Scripting Interpreter: PowerShell" and "execution" in ps.tactics
    assert ps.url == "https://attack.mitre.org/techniques/T1059/001" and ps.mitigations
    assert all(t.id.startswith("T1059") or "powershell" in t.full_name.lower() for t in kb.search("powershell"))
    assert all("discovery" in t.tactics for t in kb.search("", tactic="discovery"))
    assert "MITRE" in kb.notice


def test_plan_techniques_scope_and_tactic(db, engagement):
    pid, cid = engagement
    assert redteam.add_planned_technique(db, cid, "T1082", target="10.50.0.10")
    assert redteam.add_planned_technique(db, cid, "T1082", target="10.50.0.10") is None       # duplicate
    with pytest.raises(RedTeamError, match="explicitly excluded"):
        redteam.add_planned_technique(db, cid, "T1082", target="10.50.0.99")
    with pytest.raises(RedTeamError, match="not in the authorised scope"):
        redteam.add_planned_technique(db, cid, "T1082", target="192.0.2.1")
    with pytest.raises(RedTeamError, match="not an ATT&CK"):
        redteam.add_planned_technique(db, cid, "T9999")
    with pytest.raises(RedTeamError, match="not part of the impact tactic"):
        redteam.add_planned_technique(db, cid, "T1082", tactic="impact")
    row = db.techniques(cid)[0]
    assert (row["attack_id"], row["tactic"], row["technique_name"]) == ("T1082", "discovery", "System Information Discovery")
    db.update_technique(row["id"], status="detected", notes="EDR alert 4411")
    row = db.techniques(cid)[0]
    assert row["status"] == "detected" and row["executed_at"]


def test_navigator_layer(db, engagement):
    pid, cid = engagement
    redteam.add_planned_technique(db, cid, "T1082", target="10.50.0.10")
    redteam.add_planned_technique(db, cid, "T1059.004", target="10.50.0.10")
    db.update_technique(db.techniques(cid)[0]["id"], status="prevented")
    layer = redteam.navigator_layer(db, cid)
    assert layer["domain"] == "enterprise-attack" and layer["versions"]["layer"] == "4.5"
    ids = {t["techniqueID"]: t for t in layer["techniques"]}
    assert set(ids) == {"T1082", "T1059.004"} and ids["T1059.004"]["tactic"] == "execution"
    json.dumps(layer)


def test_atomic_tests_parsed_from_real_files():
    tests = redteam.atomic_tests("T1082", ATOMICS)
    assert len(tests) > 30 and tests[0].number == 1
    linux = [t for t in tests if "linux" in t.platforms]
    assert linux and all(t.executor in ("sh", "bash", "command_prompt", "powershell", "manual") for t in tests)
    assert all(len(t.guid) == 36 for t in tests)
    assert redteam.atomic_tests("T1003", ATOMICS) == []                 # not in the fixture set
    with pytest.raises(RedTeamError):
        redteam.atomic_tests("../../etc", ATOMICS)


def test_atomic_plan_needs_roe_and_selection(db, engagement, tmp_path):
    pid, cid = engagement
    redteam.add_planned_technique(db, cid, "T1082", target="10.50.0.10")
    row = db.techniques(cid)[0]
    linux = [t for t in redteam.atomic_tests("T1082", ATOMICS) if "linux" in t.platforms][0]
    with pytest.raises(RedTeamError, match="Rules of Engagement"):
        redteam.export_atomic_plan(db, cid, TODAY, ATOMICS)
    add_roe(db, pid, tmp_path)
    with pytest.raises(RedTeamError, match="no atomic tests are selected"):
        redteam.export_atomic_plan(db, cid, TODAY, ATOMICS)
    db.update_technique(row["id"], atomic_tests=[linux.guid])
    out = redteam.export_atomic_plan(db, cid, TODAY, ATOMICS)
    text = out.read_text()
    assert f"Invoke-AtomicTest T1082 -TestGuids {linux.guid} -GetPrereqs" in text
    assert "Target: 10.50.0.10" in text and "RT-7" in text and "SOC +1 555 0100" in text
    assert any(e["kind"] == "export" for e in db.evidence_items(pid))
    db.update_technique(row["id"], atomic_tests=["00000000-0000-0000-0000-000000000000"])
    with pytest.raises(RedTeamError, match="not in the installed"):
        redteam.export_atomic_plan(db, cid, TODAY, ATOMICS)
    with pytest.raises(RedTeamError, match="Rules of Engagement"):
        redteam.export_atomic_plan(db, cid, date(2026, 7, 1), ATOMICS)


# --- Caldera ---------------------------------------------------------------------
LINKS = [
    {"ability": {"technique_id": "T1082", "tactic": "discovery", "name": "Find OS version"}, "status": 0,
     "host": "10.50.0.10", "finish": "2026-06-10T10:00:00Z", "paw": "abcd"},
    {"ability": {"technique_id": "T1059.004", "tactic": "execution", "name": "Shell"}, "status": 1,
     "host": "10.50.0.10", "finish": "2026-06-10T10:01:00Z"},
    {"ability": {"technique_id": "T1082", "tactic": "discovery", "name": "Find OS version"}, "status": 0,
     "host": "10.50.0.99", "finish": "2026-06-10T10:02:00Z"},                 # excluded host
    {"ability": {"technique_id": "", "name": "no technique"}, "status": 0, "host": "10.50.0.10"},
]


class FakeCaldera(BaseHTTPRequestHandler):
    """Answers like Caldera's REST API v2 for the endpoints NEXORIS reads."""

    def do_GET(self):
        if self.headers.get("KEY") != "secret-key":
            self.send_response(401)
            self.end_headers()
            return
        routes = {"/api/v2/health": {"application": "CALDERA", "version": "5.x"},
                  "/api/v2/operations": [{"id": "op-1", "name": "Discovery run", "state": "finished"}],
                  "/api/v2/operations/op-1/links": LINKS}
        if self.path not in routes:
            self.send_response(404)
            self.end_headers()
            return
        body = json.dumps(routes[self.path]).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


@pytest.fixture
def caldera():
    srv = HTTPServer(("127.0.0.1", 0), FakeCaldera)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()


def test_caldera_client_and_import(db, engagement, tmp_path, caldera):
    pid, cid = engagement
    client = redteam.CalderaClient(caldera, "secret-key")
    assert client.health()["application"] == "CALDERA"
    assert client.operations()[0]["id"] == "op-1"
    with pytest.raises(RedTeamError, match="refused the API key"):
        redteam.CalderaClient(caldera, "wrong").operations()
    with pytest.raises(RedTeamError, match="Rules of Engagement"):
        redteam.import_caldera_operation(db, cid, client, "op-1", TODAY)
    add_roe(db, pid, tmp_path)
    added, skipped = redteam.import_caldera_operation(db, cid, client, "op-1", TODAY)
    assert (added, skipped) == (2, 1)
    rows = {r["attack_id"]: r for r in db.techniques(cid)}
    assert rows["T1082"]["status"] == "executed" and rows["T1082"]["source"] == "caldera"
    assert rows["T1082"]["executed_at"] == "2026-06-10T10:00:00Z" and rows["T1082"]["target"] == "10.50.0.10"
    assert rows["T1059.004"]["status"] == "skipped" and "link status 1" in rows["T1059.004"]["notes"]
    with pytest.raises(RedTeamError, match="invalid operation id"):
        client.links("../../admin")


def test_caldera_url_rules(db, engagement):
    pid, _ = engagement
    scope = db.scope(pid)
    assert redteam.check_caldera_url("http://127.0.0.1:8888/") == "http://127.0.0.1:8888"
    assert redteam.check_caldera_url("http://localhost:8888") == "http://localhost:8888"
    assert redteam.check_caldera_url("https://10.50.0.5:8443", scope) == "https://10.50.0.5:8443"
    with pytest.raises(RedTeamError, match="must use https"):
        redteam.check_caldera_url("http://10.50.0.5:8888", scope)
    with pytest.raises(RedTeamError, match="not in this engagement's scope"):
        redteam.check_caldera_url("https://caldera.example.org", scope)
    with pytest.raises(RedTeamError):
        redteam.check_caldera_url("file:///etc/passwd")


def test_caldera_settings_private(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "cfg"))
    redteam.save_caldera_settings(redteam.CalderaSettings("http://127.0.0.1:8888", "k"))
    f = redteam.caldera_settings_path()
    assert oct(f.stat().st_mode & 0o777) == "0o600"
    assert redteam.load_caldera_settings().api_key == "k"
