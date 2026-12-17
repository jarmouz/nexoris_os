from pathlib import Path
import os
import stat

import pytest

from nexoris_cc.db import MIGRATIONS, Database


def test_schema_version_and_tables(db):
    assert db.schema_version == len(MIGRATIONS)
    tables = {r[0] for r in db.conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    assert {"projects", "scope_entries", "assets", "services", "findings", "evidence", "custody_events",
            "campaigns", "campaign_techniques", "osint_results", "favorites", "activity_log",
            "rules_of_engagement", "scan_runs", "timeline_events"} <= tables


def test_database_file_is_private(tmp_path):
    d = Database(tmp_path / "x.db")
    assert stat.S_IMODE(os.stat(tmp_path / "x.db").st_mode) == 0o600
    d.close()


def test_reopen_is_idempotent(tmp_path):
    Database(tmp_path / "x.db").close()
    d = Database(tmp_path / "x.db")
    assert d.schema_version == len(MIGRATIONS)
    d.close()


def test_project_and_scope(db):
    pid = db.create_project("Test", "pentest", client="ACME", authorization_ref="SOW-1", authorized_by="CISO")
    db.add_scope(pid, "192.0.2.0/24")
    db.add_scope(pid, "192.0.2.9", in_scope=False)
    db.add_scope(pid, "192.0.2.0/24")  # duplicate ignored
    assert len(db.scope_rows(pid)) == 2
    scope = db.scope(pid)
    assert scope.is_allowed("192.0.2.1") and not scope.is_allowed("192.0.2.9")
    actions = [r["action"] for r in db.recent_activity()]
    assert actions[0] == "scope.add" and "project.create" in actions


def test_project_validation(db):
    with pytest.raises(ValueError):
        db.create_project("x", "hacking")
    with pytest.raises(ValueError):
        db.create_project("   ", "pentest")


def test_cascade_delete(db):
    pid = db.create_project("Gone", "osint")
    db.add_scope(pid, "example.org")
    db.delete_project(pid)
    assert db.conn.execute("SELECT COUNT(*) FROM scope_entries").fetchone()[0] == 0


def test_findings_sorted_by_severity(db):
    pid = db.create_project("F", "pentest")
    db.add_finding(pid, "low thing", "low")
    db.add_finding(pid, "crit thing", "critical", cvss_score=9.8, references=["CVE-2024-0001"])
    db.add_finding(pid, "med thing", "medium")
    assert [f["severity"] for f in db.findings(pid)] == ["critical", "medium", "low"]
    with pytest.raises(ValueError):
        db.add_finding(pid, "x", "catastrophic")


def test_chain_of_custody_detects_tampering(db, tmp_path):
    pid = db.create_project("Case 7", "dfir")
    ev = tmp_path / "disk.img"
    ev.write_bytes(b"\x00" * 4096 + b"evidence")
    eid = db.add_evidence(pid, ev, "disk image", location="locker A")
    db.add_custody_event(eid, "transferred", "analyst2", "lab", "handed over")
    db.add_custody_event(eid, "analyzed", "analyst2", "lab")
    assert db.verify_custody_chain(eid) == (True, "chain intact")
    assert db.verify_evidence_file(eid)[0] is True

    # Edit history: change the actor of the middle event.
    db.conn.execute("UPDATE custody_events SET actor='mallory' WHERE action='transferred'")
    ok, why = db.verify_custody_chain(eid)
    assert not ok and "does not match" in why

    # The stored copy is read-only and independent of the original.
    stored = Path(db.evidence_item(eid)["path"])
    assert stored != ev.resolve() and stored.stat().st_mode & 0o777 == 0o400
    ev.write_bytes(b"original changed")
    assert db.verify_evidence_file(eid)[0] is True

    # The stored copy modified on disk.
    stored.chmod(0o600)
    stored.write_bytes(b"tampered")
    ok, why = db.verify_evidence_file(eid)
    assert not ok and "mismatch" in why


def test_evidence_hashed_in_place(db, tmp_path):
    pid = db.create_project("Case 9", "dfir")
    img = tmp_path / "big.img"
    img.write_bytes(b"x" * 10000)
    eid = db.add_evidence(pid, img, "disk", store=False)
    row = db.evidence_item(eid)
    assert row["path"] == str(img.resolve()) and row["stored"] == 0
    img.write_bytes(b"y")
    assert db.verify_evidence_file(eid)[0] is False


def test_custody_deletion_breaks_chain(db, tmp_path):
    pid = db.create_project("Case 8", "dfir")
    f = tmp_path / "mem.raw"
    f.write_bytes(b"ram")
    eid = db.add_evidence(pid, f, "memory")
    db.add_custody_event(eid, "stored", "a")
    db.add_custody_event(eid, "returned", "a")
    db.conn.execute("DELETE FROM custody_events WHERE action='stored'")
    assert db.verify_custody_chain(eid)[0] is False


def test_attack_id_constraint(db):
    pid = db.create_project("RT", "redteam")
    cid = db.conn.execute("INSERT INTO campaigns (project_id, name, created_at) VALUES (?, 'c', 'now')", (pid,)).lastrowid
    db.conn.execute("INSERT INTO campaign_techniques (campaign_id, attack_id, tactic) VALUES (?, 'T1059.001', 'execution')", (cid,))
    import sqlite3
    with pytest.raises(sqlite3.IntegrityError):
        db.conn.execute("INSERT INTO campaign_techniques (campaign_id, attack_id, tactic) VALUES (?, 'X1', 'x')", (cid,))


def test_favorites(db):
    db.set_favorite("nmap", True)
    db.set_favorite("nmap", True)
    db.set_favorite("yara", True)
    db.set_favorite("yara", False)
    assert db.favorites() == {"nmap"}
