import json
import shutil
import threading
from datetime import date
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest

from nexoris_cc import importers, scans
from nexoris_cc.scans import LaunchError

TODAY = date(2026, 6, 15)


def no_dns(host):
    return []


@pytest.fixture
def project(db):
    pid = db.create_project("ACME external", "pentest", authorization_ref="SOW-42", authorized_by="CISO",
                            start_date="2026-06-01", end_date="2026-06-30")
    for entry in ("10.10.0.0/24", "app.example.com", "*.lab.example.com", "127.0.0.1"):
        db.add_scope(pid, entry)
    db.add_scope(pid, "10.10.0.5", in_scope=False)
    db.add_scope(pid, "db.lab.example.com", in_scope=False)
    return pid


def prep(db, pid, profile, targets, **kw):
    kw.setdefault("today", TODAY)
    kw.setdefault("resolver", no_dns)
    kw.setdefault("binary", "/usr/bin/" + scans.PROFILE_BY_ID[profile].binary)
    return scans.prepare(db, pid, profile, targets, **kw)


def test_network_targets_and_exclusions(db, project):
    p = prep(db, project, "nmap-top", ["10.10.0.0/28", "app.example.com", "web.lab.example.com"])
    assert p.targets == ["10.10.0.0/28", "app.example.com", "web.lab.example.com"]
    assert p.argv[-5:-3] == ["--exclude", "10.10.0.5"]
    assert p.argv[0] == "/usr/bin/nmap" and "-sT" in p.argv
    assert str(p.output).startswith(str(db.project_folder(project, "scans")))
    assert p.argv[p.argv.index("-oX") + 1] == str(p.output)


@pytest.mark.parametrize("target, reason", [
    ("10.10.1.1", "not in the authorised scope"),
    ("10.10.0.5", "explicitly excluded"),
    ("10.10.0.0/23", "not entirely inside"),
    ("10.10.0.4/30", "explicitly excluded"),      # contains the excluded host, so it is narrowed... no: 4/30 ⊄ 5/32
    ("db.lab.example.com", "explicitly excluded"),
    ("*.lab.example.com", "wildcard cannot be scanned"),
    ("-oG/tmp/x", "cannot start with '-'"),
    ("10.10.0.1;id", "not an IP"),
    ("evil.example.org", "not in the authorised scope"),
])
def test_refused_targets(db, project, target, reason):
    if target == "10.10.0.4/30":
        # 10.10.0.4/30 overlaps the excluded host: allowed, with the exclusion passed on.
        p = prep(db, project, "nmap-top", [target])
        assert "--exclude" in p.argv
        return
    with pytest.raises(LaunchError, match=reason.replace("(", r"\(")):
        prep(db, project, "nmap-top", [target])


def test_dns_answer_in_exclusion_is_refused(db, project):
    with pytest.raises(LaunchError, match="resolves to 10.10.0.5"):
        prep(db, project, "nmap-top", ["app.example.com"], resolver=lambda h: ["10.10.0.5"])
    p = prep(db, project, "nmap-top", ["app.example.com"], resolver=lambda h: ["192.0.2.7"])
    assert any("not in the IP scope" in w for w in p.warnings)


def test_web_profile_targets(db, project):
    p = prep(db, project, "nuclei-safe", ["app.example.com", "http://web.lab.example.com/login"])
    assert p.targets == ["https://app.example.com", "http://web.lab.example.com/login"]
    assert p.targets_file.read_text().split() == p.targets
    assert "-l" in p.argv and str(p.targets_file) in p.argv
    with pytest.raises(LaunchError, match="URLs or single hosts"):
        prep(db, project, "whatweb", ["10.10.0.0/28"])


def test_project_window_status_and_authorisation(db, project):
    with pytest.raises(LaunchError, match="ended on 2026-06-30"):
        prep(db, project, "nmap-top", ["10.10.0.1"], today=date(2026, 7, 1))
    with pytest.raises(LaunchError, match="starts on 2026-06-01"):
        prep(db, project, "nmap-top", ["10.10.0.1"], today=date(2026, 5, 31))
    db.set_project_status(project, "closed")
    with pytest.raises(LaunchError, match="closed"):
        prep(db, project, "nmap-top", ["10.10.0.1"])
    other = db.create_project("No paperwork", "pentest")
    db.add_scope(other, "10.20.0.1")
    with pytest.raises(LaunchError, match="no authorisation reference"):
        prep(db, other, "nmap-top", ["10.20.0.1"])


def test_redteam_needs_valid_roe(db, tmp_path):
    pid = db.create_project("Op Nightjar", "redteam", authorization_ref="RT-1", authorized_by="CISO")
    db.add_scope(pid, "10.30.0.0/24")
    with pytest.raises(LaunchError, match="Rules of Engagement"):
        prep(db, pid, "nmap-discovery", ["10.30.0.1"])
    roe = tmp_path / "roe.pdf"
    roe.write_bytes(b"%PDF-1.4 signed rules")
    db.add_roe(pid, roe, "2026-06-01", "2026-06-20", emergency_contact="SOC +1 555 0100")
    assert prep(db, pid, "nmap-discovery", ["10.30.0.1"]).targets == ["10.30.0.1"]
    with pytest.raises(LaunchError, match="Rules of Engagement"):
        prep(db, pid, "nmap-discovery", ["10.30.0.1"], today=date(2026, 6, 21))


def test_address_limit(db):
    pid = db.create_project("Big", "pentest", authorization_ref="X")
    db.add_scope(pid, "10.0.0.0/8", allow_wide=True)
    with pytest.raises(LaunchError, match="limit is 65536"):
        prep(db, pid, "nmap-discovery", ["10.0.0.0/15"])


def test_missing_binary(db, project, monkeypatch):
    monkeypatch.setattr(scans, "find_binary", lambda name: None)
    with pytest.raises(LaunchError, match="install 'nuclei'"):
        scans.prepare(db, project, "nuclei-safe", ["app.example.com"], today=TODAY, resolver=no_dns)


# --- importers ---------------------------------------------------------------
NMAP_XML = """<?xml version="1.0" encoding="UTF-8"?>
<nmaprun scanner="nmap" args="nmap -sT -sV -oX - 10.10.0.0/28" version="7.95">
<host><status state="up"/><address addr="10.10.0.2" addrtype="ipv4"/>
<hostnames><hostname name="web01.acme.test" type="PTR"/></hostnames>
<ports>
<port protocol="tcp" portid="22"><state state="open"/><service name="ssh" product="OpenSSH" version="9.6p1" extrainfo="Debian 5"/></port>
<port protocol="tcp" portid="443"><state state="open"/><service name="https" product="nginx" version="1.26.0"/>
<script id="http-title" output="ACME portal"/></port>
<port protocol="tcp" portid="8080"><state state="closed"/></port>
</ports></host>
<host><status state="down"/><address addr="10.10.0.3" addrtype="ipv4"/></host>
<host><status state="up"/><address addr="10.10.0.5" addrtype="ipv4"/>
<ports><port protocol="tcp" portid="5432"><state state="open"/><service name="postgresql"/></port></ports></host>
<host><status state="up"/><address addr="192.0.2.9" addrtype="ipv4"/></host>
</nmaprun>
"""


def test_import_nmap_respects_scope(db, project, tmp_path):
    f = tmp_path / "scan.xml"
    f.write_text(NMAP_XML)
    r = importers.import_file(db, project, None, f)
    assert (r.assets, r.services) == (1, 2)
    assert sorted(r.out_of_scope) == ["10.10.0.5", "192.0.2.9"]       # excluded host, foreign host
    asset = db.assets(project)[0]
    assert asset["value"] == "10.10.0.2" and asset["hostname"] == "web01.acme.test" and asset["open_ports"] == 2
    svc = {s["port"]: s for s in db.services(asset["id"])}
    assert svc[22]["product"] == "OpenSSH" and svc[22]["version"] == "9.6p1 Debian 5"
    # Re-import is idempotent.
    importers.import_file(db, project, "nmap-xml", f)
    assert len(db.assets(project)) == 1 and len(db.services(asset["id"])) == 2


def test_nmap_xml_entity_expansion_is_refused(db, project, tmp_path):
    f = tmp_path / "bomb.xml"
    f.write_text('<?xml version="1.0"?><!DOCTYPE x [<!ENTITY a "aaaaaaaaaa"><!ENTITY b "&a;&a;&a;&a;">]>'
                 '<nmaprun><host><address addr="&b;" addrtype="ipv4"/></host></nmaprun>')
    with pytest.raises(importers.ImportError_):
        importers.import_file(db, project, "nmap-xml", f)


def nuclei_line(template, severity, matched, **info):
    return json.dumps({"template-id": template, "type": "http", "host": matched.split("/")[0] + "//" + matched.split("/")[2],
                       "matched-at": matched, "ip": "10.10.0.2",
                       "info": {"name": template.replace("-", " ").title(), "severity": severity, **info}})


def test_import_nuclei_findings(db, project, tmp_path):
    f = tmp_path / "nuclei.jsonl"
    f.write_text("\n".join([
        nuclei_line("git-config", "medium", "https://app.example.com/.git/config",
                    description="Git configuration exposed.", reference=["https://example.org/git"],
                    classification={"cve-id": None, "cvss-score": 5.3,
                                    "cvss-metrics": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"}),
        nuclei_line("CVE-2099-0001", "critical", "https://app.example.com/api",
                    classification={"cve-id": ["CVE-2099-0001"]}, remediation="Upgrade."),
        nuclei_line("tech-detect", "info", "https://evil.example.org/"),
    ]) + "\n")
    r = importers.import_file(db, project, None, f)
    assert (r.findings, r.out_of_scope) == (2, ["https://evil.example.org/"])
    rows = db.findings(project)
    assert [x["severity"] for x in rows] == ["critical", "medium"]
    crit, med = rows
    assert "nvd.nist.gov/vuln/detail/CVE-2099-0001" in crit["references_json"] and crit["remediation"] == "Upgrade."
    assert med["cvss_score"] == 5.3 and med["cvss_vector"].startswith("CVSS:3.1/")
    r2 = importers.import_file(db, project, None, f)
    assert (r2.findings, r2.duplicates) == (0, 2)


def test_import_whatweb(db, project, tmp_path):
    f = tmp_path / "ww.json"
    f.write_text(json.dumps([{"target": "https://app.example.com", "http_status": 200,
                              "plugins": {"nginx": {"version": ["1.26.0"]}, "HTML5": {}}},
                             {"target": "https://evil.example.org", "http_status": 200, "plugins": {}}]))
    r = importers.import_file(db, project, None, f)
    assert r.assets == 1 and r.out_of_scope == ["https://evil.example.org"]
    assert "nginx 1.26.0" in db.assets(project)[0]["notes"]


def test_unknown_file_refused(db, project, tmp_path):
    f = tmp_path / "x.txt"
    f.write_text("hello")
    with pytest.raises(importers.ImportError_, match="unrecognised"):
        importers.import_file(db, project, None, f)


# --- real nmap ---------------------------------------------------------------
class _Hello(BaseHTTPRequestHandler):
    server_version = "NexorisTest/1.0"

    def do_GET(self):
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"hello")

    def log_message(self, *a):
        pass


@pytest.mark.skipif(shutil.which("nmap") is None, reason="nmap not installed")
def test_real_nmap_scan_of_a_local_service(db):
    srv = HTTPServer(("127.0.0.1", 0), _Hello)
    port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        pid = db.create_project("Local lab", "pentest", authorization_ref="LAB-1", authorized_by="me")
        db.add_scope(pid, "127.0.0.1")
        p = scans.prepare(db, pid, "nmap-top", ["127.0.0.1"], resolver=no_dns)
        # Scan only the test port (the profile's port list stays as is; this keeps the test fast).
        i = p.argv.index("--top-ports")
        p.argv[i:i + 2] = ["-p", str(port)]
        run_id, summary = scans.run(db, p, timeout=300)
    finally:
        srv.shutdown()
    run = db.scan_run(run_id)
    assert run["status"] == "finished" and run["exit_code"] == 0, summary
    assert len(run["output_sha256"]) == 64
    asset = db.assets(pid)[0]
    services = db.services(asset["id"])
    assert asset["value"] == "127.0.0.1" and [(s["port"], s["state"]) for s in services] == [(port, "open")]
    ev = [e for e in db.evidence_items(pid) if e["kind"] == "scan-output"]
    assert len(ev) == 1 and db.verify_evidence_file(ev[0]["id"])[0]
