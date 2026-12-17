#!/usr/bin/env python3
"""End-to-end check of the four workspaces against the installed Control Center.

Run it as an ordinary user on a NEXORIS system (or a Debian 13 chroot with the
nexoris-control-center package installed), with ``python3 -I`` so the installed
package is used rather than a source checkout:

    python3 -I scripts/validation/e2e_workspaces.py --out /tmp/e2e

Everything happens on this machine: the "target" is a throw-away HTTP service on
127.0.0.1, the DNS zone is served from 127.0.0.1, and the disk image is built
here. Data lives in a temporary XDG directory under --out. The script exits
non-zero on the first failed check and prints one line per check.

With --screenshots, each workspace is rendered offscreen to PNG.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

CHECKS: list[str] = []


def check(cond: bool, what: str, detail: str = "") -> None:
    if not cond:
        print(f"FAIL  {what}" + (f": {detail}" if detail else ""))
        sys.exit(1)
    CHECKS.append(what)
    print(f"PASS  {what}")


class _Web(BaseHTTPRequestHandler):
    server_version = "LabWeb/1.0"

    def do_GET(self):
        body = b"<html><title>Lab</title>Index of /</html>"
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


def dns_server(zone: dict) -> tuple[socket.socket, int]:
    import dns.message
    import dns.rcode
    import dns.rdatatype
    import dns.rrset

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("127.0.0.1", 0))

    def serve():
        while True:
            try:
                data, addr = sock.recvfrom(4096)
            except OSError:
                return
            q = dns.message.from_wire(data)
            r = dns.message.make_response(q)
            name, rtype = q.question[0].name.to_text().lower(), dns.rdatatype.to_text(q.question[0].rdtype)
            if (name, rtype) in zone:
                r.answer.append(dns.rrset.from_text_list(name, 300, "IN", rtype, zone[(name, rtype)]))
            elif name not in {k[0] for k in zone}:
                r.set_rcode(dns.rcode.NXDOMAIN)
            sock.sendto(r.to_wire(), addr)

    threading.Thread(target=serve, daemon=True).start()
    return sock, sock.getsockname()[1]


def disk_image(work: Path) -> Path:
    env = {"PATH": "/usr/sbin:/sbin:/usr/bin:/bin", "E2FSPROGS_FAKE_TIME": "1781000000"}
    content = work / "content"
    (content / "home/alice").mkdir(parents=True)
    (content / "home/alice/notes.txt").write_text("meeting at 10\n")
    (content / "home/alice/exfil.zip").write_bytes(b"PK\x03\x04" + b"\0" * 2000)
    part = work / "part.img"
    subprocess.run(["mkfs.ext4", "-q", "-F", "-L", "CASEFS", "-d", str(content), str(part), "6M"], check=True, env=env)
    subprocess.run(["debugfs", "-w", "-R", "rm /home/alice/exfil.zip", str(part)], check=True, capture_output=True,
                   env=env)
    disk = work / "usb-stick.img"
    with open(disk, "wb") as fh:
        fh.truncate(8 * 2**20)
    subprocess.run(["sfdisk", "-q", str(disk)], input="label: dos\nstart=2048, type=83\n", text=True, check=True,
                   env=env)
    with open(disk, "r+b") as fh, open(part, "rb") as p:
        fh.seek(2048 * 512)
        fh.write(p.read())
    return disk


def pdf_text(path: Path) -> str:
    """Text of a PDF with all whitespace removed, so words wrapped inside table cells still match."""
    out = subprocess.run(["pdftotext", str(path), "-"], capture_output=True, text=True, check=True).stdout
    return "".join(out.split())


def has(text: str, *needles: str) -> list[str]:
    """The needles missing from pdf_text() output."""
    return [n for n in needles if "".join(n.split()) not in text]


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--screenshots", action="store_true")
    args = ap.parse_args()
    out = args.out.resolve()
    out.mkdir(parents=True, exist_ok=True)
    home = Path(tempfile.mkdtemp(prefix="nx-e2e-", dir=out))
    os.environ["XDG_DATA_HOME"] = str(home / "data")
    os.environ["XDG_CONFIG_HOME"] = str(home / "config")
    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

    if args.screenshots:                       # widgets need a QApplication; create it before anything else does
        from PySide6.QtWidgets import QApplication
        qt_app = QApplication([])
    import nexoris_cc
    from nexoris_cc import cvss, dfir, osint, redteam, reports, scans
    from nexoris_cc.db import Database

    print(f"nexoris_cc from {Path(nexoris_cc.__file__).parent}")
    check(os.geteuid() != 0, "running as an unprivileged user")
    db = Database(home / "nexoris.db")

    # ---------------------------------------------------------------- Pentest
    srv = HTTPServer(("127.0.0.1", 0), _Web)
    port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    pid = db.create_project("Lab web assessment", "pentest", client="NEXORIS QA", authorization_ref="QA-2026-07",
                            authorized_by="QA lead", description="End-to-end validation engagement.")
    db.add_scope(pid, "127.0.0.1")
    db.add_scope(pid, "127.0.0.2", in_scope=False, note="out of scope by agreement")
    try:
        scans.prepare(db, pid, "nmap-top", ["10.0.0.0/8"])
        check(False, "out-of-scope scan refused")
    except scans.LaunchError as exc:
        check("not in the authorised scope" in str(exc) or "scope" in str(exc), "out-of-scope scan refused", str(exc))
    prepared = scans.prepare(db, pid, "nmap-top", ["127.0.0.1"])
    i = prepared.argv.index("--top-ports")
    prepared.argv[i:i + 2] = ["-p", f"{port},1"]          # the lab service plus a closed port, to stay quick
    run_id, summary = scans.run(db, prepared, timeout=600)
    run = db.scan_run(run_id)
    check(run["status"] == "finished" and run["exit_code"] == 0, "nmap scan ran as the user", summary)
    services = db.services(db.assets(pid)[0]["id"])
    check([(s["port"], s["state"]) for s in services] == [(port, "open")], "open port imported as an asset service")
    check(any(e["kind"] == "scan-output" for e in db.evidence_items(pid)), "scan output kept as evidence")

    vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"
    fid = db.add_finding(pid, "Directory listing exposes file names", severity=cvss.severity(cvss.base_score(vector)),
                         cvss_vector=vector, cvss_score=cvss.base_score(vector), affected=f"http://127.0.0.1:{port}/",
                         description="The web root returns an automatic index.",
                         remediation="Disable automatic indexes on the web server.")
    check(cvss.base_score(vector) == 5.3, "CVSS 3.1 base score computed (5.3)")
    shot = out / "evidence-response.txt"
    with urllib.request.urlopen(f"http://127.0.0.1:{port}/", timeout=10) as resp:  # noqa: S310 - local lab
        shot.write_text(f"HTTP {resp.status}\n{resp.headers}\n{resp.read().decode()}")
    eid = db.add_evidence(pid, shot, "HTTP response showing the index", collected_by="qa", finding_id=fid)
    check(db.verify_evidence_file(eid)[0], "evidence stored and hash verified")
    srv.shutdown()
    report = reports.generate(db, pid)
    text = pdf_text(report)
    missing = has(text, "Lab web assessment", "QA-2026-07", "Directory listing exposes file names", "5.3",
                  "127.0.0.2", f"{port}/tcp")
    check(not missing, "pentest PDF report contains scope, authorisation, services and findings", f"missing {missing}")

    # --------------------------------------------------------------- Red Team
    rid = db.create_project("Purple team exercise", "redteam", client="NEXORIS QA", authorization_ref="RT-2026-03",
                            authorized_by="CISO")
    db.add_scope(rid, "10.20.0.0/24")
    roe_doc = out / "roe.txt"
    roe_doc.write_text("Rules of Engagement — lab only, no destructive actions, stop on request.\n")
    today = time.strftime("%Y-%m-%d", time.gmtime())
    db.add_roe(rid, roe_doc, today, "2099-12-31", emergency_contact="SOC duty phone",
               restrictions="No production systems")
    cid = db.create_campaign(rid, "Discovery detection", "Do discovery techniques raise alerts?")
    for tech, target in (("T1082", "10.20.0.15"), ("T1059.004", "10.20.0.15"), ("T1016", "10.20.0.16")):
        redteam.add_planned_technique(db, cid, tech, target)
    try:
        redteam.add_planned_technique(db, cid, "T1082", "192.168.1.1")
        check(False, "technique against an out-of-scope host refused")
    except redteam.RedTeamError:
        check(True, "technique against an out-of-scope host refused")
    techs = {t["attack_id"]: t["id"] for t in db.techniques(cid)}
    db.update_technique(techs["T1082"], status="detected", notes="EDR alert 4411")
    db.update_technique(techs["T1059.004"], status="executed")
    layer = redteam.navigator_layer(db, cid)
    check(len(layer["techniques"]) == 3 and layer["domain"] == "enterprise-attack", "ATT&CK Navigator layer built")
    if redteam.atomics_dir().is_dir():
        tests = redteam.atomic_tests("T1082")
        check(bool(tests), "Atomic Red Team tests listed for T1082")
        db.update_technique(techs["T1082"], atomic_tests=[tests[0].guid])
        plan = redteam.export_atomic_plan(db, cid)
        check("Invoke-AtomicTest T1082 -TestGuids" in plan.read_text(), "Atomic execution plan exported (not run)")
    else:
        print(f"SKIP  Atomic Red Team plan: no atomics at {redteam.atomics_dir()}")
    text = pdf_text(reports.generate(db, rid))
    missing = has(text, "Discovery detection", "T1082", "SOC duty phone", "Detection/prevention rate")
    check(not missing, "red team PDF report contains campaign and RoE", f"missing {missing}")

    # ------------------------------------------------------------------- DFIR
    did = db.create_project("Case 2026-014", "dfir", client="Internal", authorization_ref="IR-14",
                            authorized_by="Legal")
    work = out / "dfir-work"
    shutil.rmtree(work, ignore_errors=True)
    work.mkdir()
    image = disk_image(work)
    ev = db.add_evidence(did, image, "USB stick image", collected_by="first responder", location="Evidence locker 3")
    db.add_custody_event(ev, "transferred", "analyst", "Lab bench 2", "received sealed")
    results = {}
    for analysis, kw in (("mmls", {}), ("fsstat", {"offset": 2048}), ("fls-timeline", {"offset": 2048})):
        prep = dfir.prepare_analysis(db, ev, analysis, **kw)
        results[analysis] = dfir.run_analysis(db, prep)
    check("ext4" in Path(db.evidence_item(results["fsstat"][0])["path"]).read_text().lower(),
          "fsstat identified the ext4 file system")
    events = db.timeline(did, search="exfil.zip")
    check(any(e["artifact"].endswith("(deleted)") for e in events), "timeline shows the deleted file",
          str([dict(e) for e in events[:2]]))
    check(db.verify_custody_chain(ev)[0], "chain of custody intact")
    actions = [c["action"] for c in db.custody_chain(ev)]
    check(actions[:2] == ["acquired", "transferred"] and actions.count("analyzed") == 3,
          "custody records acquisition, transfer and each analysis")
    text = pdf_text(reports.generate(db, did))
    missing = has(text, "USB stick image", "Evidence locker 3", "chain intact", "received sealed")
    check(not missing, "DFIR PDF report contains evidence register and custody", f"missing {missing}")

    # ------------------------------------------------------------------ OSINT
    oid = db.create_project("ACME exposure review", "osint", authorization_ref="OS-2026-01", authorized_by="Legal")
    db.add_scope(oid, "acme.test")
    db.add_scope(oid, "*.acme.test")
    sock, dport = dns_server({
        ("acme.test.", "A"): ["203.0.113.10"],
        ("acme.test.", "MX"): ["10 mail.acme.test."],
        ("acme.test.", "TXT"): ['"v=spf1 -all"'],
        ("acme.test.", "NS"): ["ns1.dnshost.example."],
    })
    n = osint.collect_dns(db, oid, "acme.test", nameserver="127.0.0.1", port=dport)
    sock.close()
    check(n == 4, "DNS records collected for an in-scope domain", str(n))
    try:
        osint.collect_dns(db, oid, "example.org", nameserver="127.0.0.1", port=dport)
        check(False, "collection for an out-of-scope domain refused")
    except osint.OsintError:
        check(True, "collection for an out-of-scope domain refused")
    js, cs = osint.export_results(db, oid)
    check(len(json.loads(js.read_text())["results"]) == 4 and cs.exists(), "OSINT results exported as evidence")

    # ------------------------------------------------------------ Screenshots
    if args.screenshots:
        from nexoris_cc.ui.theme import stylesheet
        from nexoris_cc.ui.workspace import WorkspacePage
        app = qt_app
        app.setStyleSheet(stylesheet())
        for kind, project, tab in (("pentest", pid, "Scans"), ("pentest", pid, "Findings"),
                                   ("redteam", rid, "Campaigns"), ("dfir", did, "Evidence & custody"),
                                   ("dfir", did, "Timeline"), ("osint", oid, "Collection")):
            page = WorkspacePage(kind, db)
            page.resize(1440, 900)
            page.reload(select=project)
            idx = [t.title for t in page.tab_list].index(tab)
            page.tabs.setCurrentIndex(idx)
            if tab == "Campaigns":
                page.tab_list[idx].search.setText("T1082")
                page.tab_list[idx].results.setCurrentRow(0)
            if tab == "Evidence & custody":
                page.tab_list[idx].table.selectRow(page.tab_list[idx].table.rowCount() - 1)
            if tab == "Findings":
                page.tab_list[idx].table.selectRow(0)
            page.show()
            for _ in range(20):
                app.processEvents()
                time.sleep(0.02)
            name = out / f"ws-{kind}-{tab.split()[0].lower()}.png"
            page.grab().save(str(name))
            print(f"saved {name}")
            page.close()
    print(f"\n{len(CHECKS)} checks passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
