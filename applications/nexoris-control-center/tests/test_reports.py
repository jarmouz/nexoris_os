import shutil
import subprocess

import pytest

from nexoris_cc import reports
from nexoris_cc.db import sha256_file


@pytest.fixture
def engagement(db, tmp_path):
    pid = db.create_project("ACME <b>external</b>", "pentest", client="ACME & Co", authorization_ref="SOW-42",
                            authorized_by="CISO", start_date="2026-01-01", end_date="2026-12-31")
    db.add_scope(pid, "10.10.0.0/24")
    db.add_scope(pid, "10.10.0.5", in_scope=False, note="prod DB")
    fid = db.add_finding(pid, "SQL injection in <login>", "critical", description="Payload ' OR 1=1 -- in the profile field",
                         cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", cvss_score=9.8)
    db.add_finding(pid, "Verbose banner", "info", status="false_positive")
    shot = tmp_path / "shot.png"
    shot.write_bytes(b"\x89PNG fake screenshot")
    db.add_evidence(pid, shot, "login bypass screenshot", finding_id=fid, kind="screenshot")
    return pid


def test_html_escapes_everything_from_the_database(db, engagement):
    html = reports.build_html(db, engagement)
    assert "ACME &lt;b&gt;external&lt;/b&gt;" in html and "<b>external</b>" not in html
    assert "SQL injection in &lt;login&gt;" in html and "ACME &amp; Co" in html
    assert "10.10.0.5" in html and "prod DB" in html
    assert "verified" in html                                # evidence re-hashed during generation
    # False positives are not counted in the summary.
    assert ">1</b>" in html.split("Results at a glance")[1].split("</table>")[0]


def test_tampered_evidence_is_flagged_in_the_report(db, engagement):
    ev = db.evidence_items(engagement)[0]
    path = __import__("pathlib").Path(ev["path"])
    path.chmod(0o600)
    path.write_bytes(b"changed")
    assert "hash mismatch" in reports.build_html(db, engagement)


@pytest.mark.skipif(shutil.which("pdftotext") is None, reason="poppler-utils not installed")
def test_pdf_generated_recorded_and_hashed(db, engagement):
    out = reports.generate(db, engagement)
    assert out.is_file() and out.read_bytes()[:5] == b"%PDF-" and oct(out.stat().st_mode & 0o777) == "0o600"
    text = subprocess.run(["pdftotext", "-layout", str(out), "-"], capture_output=True, text=True, check=True).stdout
    for expected in ("Penetration Test Report", "ACME <b>external</b>", "SOW-42", "SQL injection in <login>",
                     "9.8", "Evidence register", "Appendix: activity log"):
        assert expected in text, expected
    # Hashes copy out of the PDF exactly (no font glyph substitutions).
    shot = [e for e in db.evidence_items(engagement) if e["kind"] == "screenshot"][0]
    assert shot["sha256"] in "".join(text.split())
    assert not any(0xE000 <= ord(ch) <= 0xF8FF for ch in text)   # no private-use code points
    assert not any(0xFB00 <= ord(ch) <= 0xFB06 for ch in text)   # no ligatures ("fi" stays two letters)
    assert "profile field" in text
    rec = db.reports(engagement)[0]
    assert rec["sha256"] == sha256_file(out)[0]
    assert any(e["kind"] == "report" and e["sha256"] == rec["sha256"] for e in db.evidence_items(engagement))
