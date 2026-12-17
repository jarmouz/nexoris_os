"""Project reports: HTML assembled from the project database, printed to PDF by Qt.

Every value that comes from the database is HTML-escaped. Evidence hashes and
the chain of custody are re-verified while the report is built, so the report
states what was true when it was generated. The finished PDF is hashed and
recorded (reports table, activity log, and as evidence of kind "report").
"""

from __future__ import annotations

import json
import os
import re
from datetime import datetime, timezone
from html import escape
from pathlib import Path

from nexoris_cc import __version__
from nexoris_cc.db import SEVERITIES, Database

SEV_COLOR = {"critical": "#b3125a", "high": "#d4431a", "medium": "#c98a00", "low": "#1f7ab8", "info": "#5b6675"}
KIND_TITLE = {"pentest": "Penetration Test Report", "redteam": "Adversary Simulation Report",
              "dfir": "Investigation Report", "osint": "OSINT Research Report"}
TIMELINE_LIMIT = 300

CSS = """
body { font-size: 9pt; color: #1a1f29; }
h1 { font-size: 22pt; color: #0b1220; margin-bottom: 2px; }
h2 { font-size: 14pt; color: #0b5c9e; margin-top: 18px; border-bottom: 1px solid #c9d3df; }
h3 { font-size: 11pt; color: #0b1220; margin-top: 12px; margin-bottom: 4px; }
table { border-collapse: collapse; margin-top: 4px; margin-bottom: 8px; }
th { background-color: #e8eef5; color: #0b1220; text-align: left; padding: 4px; font-weight: 600; }
td { padding: 4px; vertical-align: top; }
.muted { color: #5b6675; }
.mono { font-family: 'DejaVu Sans Mono', monospace; font-size: 8pt; }
.brand { color: #0aa6d6; font-size: 11pt; font-weight: 700; letter-spacing: 3px; }
.ok { color: #13803d; font-weight: 600; }
.bad { color: #b3125a; font-weight: 600; }
"""


def _e(value) -> str:
    return escape("" if value is None else str(value))


def _ts(value) -> str:
    """UTC timestamp for a table cell: '2026-06-01 08:00:00' (breakable, unlike the ISO 'T' form)."""
    text = "" if value is None else str(value)
    m = re.fullmatch(r"(\d{4}-\d{2}-\d{2})[T ](\d{2}:\d{2}:\d{2})(\.\d+)?(Z|\+00:00)?", text)
    return _e(f"{m.group(1)} {m.group(2)}{m.group(3) or ''}" if m else text)


def _hash(value) -> str:
    """A digest in groups of 16 hex digits, so table columns can wrap it; it reads back with spaces removed."""
    text = "" if value is None else str(value)
    return "<span class='mono'>" + " ".join(_e(text[i:i + 16]) for i in range(0, len(text), 16)) + "</span>"


def _p(text: str) -> str:
    """Escaped multi-line text as paragraphs."""
    return "".join(f"<p>{_e(par).replace(chr(10), '<br>')}</p>" for par in str(text or "").split("\n\n") if par.strip())


def _table(headers: list[str], rows: list[list[str]], widths: list[int] | None = None) -> str:
    """rows contain already-escaped HTML cells."""
    head = "".join(f"<th width='{widths[i]}%'>{_e(h)}</th>" if widths else f"<th>{_e(h)}</th>"
                   for i, h in enumerate(headers))
    body = "".join("<tr>" + "".join(f"<td>{c}</td>" for c in r) + "</tr>" for r in rows)
    header = f"<tr>{head}</tr>" if any(headers) else ""
    return f"<table width='100%' border='1' cellspacing='0' cellpadding='4' style='border-color:#c9d3df'>" \
           f"{header}{body}</table>"


def _sev(sev: str) -> str:
    return f"<span style='color:{SEV_COLOR.get(sev, '#000')}; font-weight:700'>{_e(sev.upper())}</span>"


def build_html(db: Database, project_id: int, generated_at: str | None = None) -> str:
    p = db.project(project_id)
    kind = p["kind"]
    generated_at = generated_at or datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    out: list[str] = [f"<html><head><style>{CSS}</style></head><body>"]
    out.append("<p class='brand'>NEXORIS OS</p>")
    out.append(f"<h1>{_e(p['name'])}</h1>")
    out.append(f"<p style='font-size:13pt; color:#0b5c9e'>{_e(KIND_TITLE[kind])}</p>")
    out.append(_table(["", ""], [
        ["Client / organisation", _e(p["client"] or "—")],
        ["Authorisation reference", _e(p["authorization_ref"] or "—")],
        ["Authorised by", _e(p["authorized_by"] or "—")],
        ["Engagement window", f"{_e(p['start_date'] or 'open')} → {_e(p['end_date'] or 'open')}"
         if p["start_date"] or p["end_date"] else "<span class='bad'>not recorded</span>"],
        ["Status", _e(p["status"])],
        ["Project ID", f"<span class='mono'>{_e(p['uuid'])}</span>"],
        ["Generated", f"{_e(generated_at)}{' by ' + _e(os.environ['USER']) if os.environ.get('USER') else ''}"
                      f" with NEXORIS Control Center {__version__}"],
    ], [30, 70]))
    out.append("<p class='muted'><b>CONFIDENTIAL.</b> This report describes security testing performed under the "
               "authorisation above, within the recorded scope. Distribute only to the people the client named.</p>")
    if p["description"]:
        out.append("<h2>Summary of the engagement</h2>" + _p(p["description"]))

    findings = db.findings(project_id)
    if kind in ("pentest", "redteam") or findings:
        counts = {s: 0 for s in SEVERITIES}
        for f in findings:
            if f["status"] != "false_positive":
                counts[f["severity"]] += 1
        out.append("<h2>Results at a glance</h2>")
        out.append(_table([s.capitalize() for s in reversed(SEVERITIES)],
                          [[f"<b style='color:{SEV_COLOR[s]}; font-size:14pt'>{counts[s]}</b>" for s in reversed(SEVERITIES)]]))

    out.append(_scope_section(db, project_id))
    if kind == "redteam":
        out.append(_roe_section(db, project_id))
    if kind == "pentest" or db.scan_runs(project_id):
        out.append(_scans_section(db, project_id))
        out.append(_assets_section(db, project_id))
    if kind == "redteam":
        out.append(_campaigns_section(db, project_id))
    if kind in ("pentest", "redteam") or findings:
        out.append(_findings_section(db, project_id, findings))
    if kind == "osint":
        out.append(_osint_section(db, project_id))
    if kind == "dfir":
        out.append(_timeline_section(db, project_id))
    out.append(_evidence_section(db, project_id, custody=(kind == "dfir")))
    out.append(_activity_section(db, project_id))
    out.append("</body></html>")
    return "".join(out)


def _scope_section(db: Database, pid: int) -> str:
    rows = [[("<span class='ok'>IN</span>" if r["in_scope"] else "<span class='bad'>OUT</span>"), _e(r["kind"]),
             f"<span class='mono'>{_e(r['value'])}</span>", _e(r["note"])] for r in db.scope_rows(pid)]
    body = _table(["", "Type", "Value", "Note"], rows, [8, 12, 45, 35]) if rows else "<p>No scope recorded.</p>"
    return "<h2>Authorised scope</h2><p>Exclusions take precedence; anything not listed was out of scope. " \
           "NEXORIS refused scan targets outside this scope.</p>" + body


def _roe_section(db: Database, pid: int) -> str:
    rows = [[_e(r["valid_from"]), _e(r["valid_to"]), _e(r["emergency_contact"]), _e(r["restrictions"]),
             _hash(r['document_sha256'])] for r in db.roe_documents(pid)]
    if not rows:
        return "<h2>Rules of Engagement</h2><p class='bad'>No Rules of Engagement document is recorded.</p>"
    return "<h2>Rules of Engagement</h2>" + _table(
        ["Valid from", "Valid to", "Emergency contact", "Restrictions", "Document SHA-256"], rows, [14, 14, 19, 25, 28])


def _scans_section(db: Database, pid: int) -> str:
    runs = list(reversed(db.scan_runs(pid)))
    if not runs:
        return "<h2>Testing activity</h2><p>No scans were launched from NEXORIS.</p>"
    rows = [[_ts(r["started_at"]), _e(r["profile"]), "<span class='mono'>" + _e(", ".join(json.loads(r["targets_json"])))
             + "</span>", _e(r["status"]), _e(r["summary"])] for r in runs]
    return "<h2>Testing activity</h2><p>Scans launched from NEXORIS, after the scope check. Each output file is kept " \
           "as evidence with its SHA-256.</p>" + _table(["Started (UTC)", "Profile", "Targets", "Status", "Result"],
                                                        rows, [17, 15, 25, 10, 33])


def _assets_section(db: Database, pid: int) -> str:
    assets = db.assets(pid)
    if not assets:
        return "<h2>Assets and services</h2><p>No assets recorded.</p>"
    rows = []
    for a in assets:
        svcs = ", ".join(f"{s['port']}/{s['protocol']} {s['name']} {s['product']} {s['version']}".strip()
                         for s in db.services(a["id"]) if s["state"].startswith("open"))
        rows.append([f"<span class='mono'>{_e(a['value'])}</span>", _e(a["hostname"]), _e(a["os"]),
                     _e(svcs or a["notes"])])
    return "<h2>Assets and services</h2>" + _table(["Asset", "Name", "OS", "Open services / notes"], rows,
                                                   [22, 20, 18, 40])


def _findings_section(db: Database, pid: int, findings) -> str:
    out = ["<h2>Findings</h2>"]
    if not findings:
        return out[0] + "<p>No findings were recorded.</p>"
    evidence_by_finding: dict[int, list] = {}
    for ev in db.evidence_items(pid):
        if ev["finding_id"]:
            evidence_by_finding.setdefault(ev["finding_id"], []).append(ev)
    summary_rows = [[str(n), _sev(f["severity"]), _e(f["title"]), _e(f["status"])]
                    for n, f in enumerate(findings, 1)]
    out.append(_table(["#", "Severity", "Title", "Status"], summary_rows, [5, 15, 62, 18]))
    for n, f in enumerate(findings, 1):
        out.append(f"<h3>{n}. {_e(f['title'])}</h3>")
        meta = [["Severity", _sev(f["severity"])], ["Status", _e(f["status"])]]
        if f["cvss_score"] is not None:
            meta.append(["CVSS", f"{f['cvss_score']:.1f} <span class='mono'>{_e(f['cvss_vector'])}</span>"])
        if f["asset_id"]:
            a = db.conn.execute("SELECT value, hostname FROM assets WHERE id = ?", (f["asset_id"],)).fetchone()
            if a:
                meta.append(["Affected asset", f"<span class='mono'>{_e(a['value'])}</span> {_e(a['hostname'])}"])
        attack = json.loads(f["attack_ids_json"] or "[]")
        if attack:
            meta.append(["MITRE ATT&CK", _e(", ".join(attack))])
        out.append(_table(["", ""], meta, [20, 80]))
        for label, key in (("Description", "description"), ("Impact", "impact"), ("Remediation", "remediation")):
            if f[key]:
                out.append(f"<p><b>{label}</b></p>{_p(f[key])}")
        refs = json.loads(f["references_json"] or "[]")
        if refs:
            out.append("<p><b>References</b></p><ul>" + "".join(f"<li class='mono'>{_e(r)}</li>" for r in refs) + "</ul>")
        evs = evidence_by_finding.get(f["id"], [])
        if evs:
            out.append("<p><b>Evidence</b></p><ul>" + "".join(
                f"<li>{_e(e['label'])} — sha256 {_hash(e['sha256'])}</li>" for e in evs) + "</ul>")
    return "".join(out)


def _campaigns_section(db: Database, pid: int) -> str:
    out = ["<h2>Campaigns and ATT&amp;CK coverage</h2>"]
    campaigns = db.campaigns(pid)
    if not campaigns:
        return out[0] + "<p>No campaigns recorded.</p>"
    for c in campaigns:
        techs = db.techniques(c["id"])
        stats = {s: sum(1 for t in techs if t["status"] == s) for s in db.TECHNIQUE_STATUSES}
        executed = stats["executed"] + stats["detected"] + stats["prevented"]
        caught = stats["detected"] + stats["prevented"]
        rate = f"{100 * caught // executed}%" if executed else "—"
        out.append(f"<h3>{_e(c['name'])} <span class='muted'>({_e(c['status'])})</span></h3>")
        if c["objective"]:
            out.append(_p(c["objective"]))
        out.append(f"<p>{len(techs)} technique(s): {executed} executed, {stats['detected']} detected, "
                   f"{stats['prevented']} prevented, {stats['skipped']} skipped, {stats['planned']} not run. "
                   f"Detection/prevention rate of executed techniques: <b>{rate}</b>.</p>")
        rows = [[_e(t["tactic"]), f"<b>{_e(t['attack_id'])}</b> {_e(t['technique_name'])}", _e(t["target"]),
                 _e(t["status"]), _ts(t["executed_at"]), _e(t["notes"])] for t in techs]
        if rows:
            out.append(_table(["Tactic", "Technique", "Target", "Outcome", "Executed (UTC)", "Notes"], rows,
                              [12, 27, 13, 11, 17, 20]))
    out.append("<p class='muted'>MITRE ATT&amp;CK® is a registered trademark of The MITRE Corporation.</p>")
    return "".join(out)


def _osint_section(db: Database, pid: int) -> str:
    results = db.osint_results(pid)
    if not results:
        return "<h2>Collected information</h2><p>No results recorded.</p>"
    rows = [[_e(r["result_type"]), f"<span class='mono'>{_e(r['value'])}</span>", _e(r["source"]), _e(r["query"]),
             "<span class='ok'>yes</span>" if r["in_scope"] else "<span class='bad'>no</span>", _ts(r["collected_at"])]
            for r in results]
    return "<h2>Collected information</h2><p>Passive, public sources only. Results outside the authorised scope are " \
           "listed for completeness and were not investigated further.</p>" + _table(
        ["Type", "Value", "Source", "Query", "In scope", "Collected (UTC)"], rows, [10, 30, 12, 16, 9, 23])


def _timeline_section(db: Database, pid: int) -> str:
    total = db.timeline_count(pid)
    if not total:
        return "<h2>Timeline</h2><p>No timeline events recorded.</p>"
    events = db.timeline(pid, limit=TIMELINE_LIMIT)
    rows = [[_ts(e["ts"]), _e(e["kind"]), _e(e["source"]), _e(e["description"]),
             f"<span class='mono'>{_e(e['artifact'])}</span>"] for e in events]
    note = f"<p class='muted'>First {TIMELINE_LIMIT} of {total} events; the full timeline is in the case database.</p>" \
        if total > TIMELINE_LIMIT else ""
    return "<h2>Timeline</h2>" + note + _table(["Time (UTC)", "Type", "Source", "Event", "Artifact"], rows,
                                              [17, 8, 12, 33, 30])


def _evidence_section(db: Database, pid: int, custody: bool) -> str:
    items = db.evidence_items(pid)
    out = ["<h2>Evidence register</h2>"]
    if not items:
        return out[0] + "<p>No evidence recorded.</p>"
    out.append("<p>Each item was re-hashed while this report was generated.</p>")
    rows = []
    for ev in items:
        ok, why = db.verify_evidence_file(ev["id"])
        chain_ok, chain_why = db.verify_custody_chain(ev["id"])
        status = "<span class='ok'>verified</span>" if ok else f"<span class='bad'>{_e(why)}</span>"
        if not chain_ok:
            status += f"<br><span class='bad'>custody: {_e(chain_why)}</span>"
        rows.append([str(ev["id"]), _e(ev["label"]), _e(ev["kind"]), _hash(ev['sha256']),
                     f"{ev['size_bytes']:,}", _ts(ev["collected_at"]), status])
    out.append(_table(["#", "Item", "Kind", "SHA-256", "Bytes", "Collected (UTC)", "Integrity"], rows,
                      [4, 19, 11, 25, 11, 17, 13]))
    if custody:
        out.append("<h2>Chain of custody</h2><p>Every event is hash-linked to the previous one; an edited or "
                   "removed event breaks the chain.</p>")
        for ev in items:
            chain = db.custody_chain(ev["id"])
            ok, why = db.verify_custody_chain(ev["id"])
            verdict = "<span class='ok'>intact</span>" if ok else f"<span class='bad'>{_e(why)}</span>"
            out.append(f"<h3>#{ev['id']} {_e(ev['label'])} — chain {verdict}</h3>")
            out.append(_table(["Time (UTC)", "Action", "Actor", "Location", "Note", "Entry hash"],
                              [[_ts(c["at"]), _e(c["action"]), _e(c["actor"]), _e(c["location"]), _e(c["note"]),
                                f"<span class='mono'>{_e(c['entry_hash'][:12])}…</span>"] for c in chain],
                              [16, 12, 13, 14, 32, 13]))
    return "".join(out)


def _activity_section(db: Database, pid: int) -> str:
    rows = [[_ts(a["ts"]), _e(a["actor"]), _e(a["action"]), _e(a["target"])[:120], _e(a["outcome"])]
            for a in db.activity(pid)]
    return "<h2>Appendix: activity log</h2><p class='muted'>Actions recorded by NEXORIS for this project.</p>" + \
        _table(["Time (UTC)", "User", "Action", "Target", "Outcome"], rows, [17, 11, 22, 40, 10])


def ensure_gui_app():
    """QTextDocument needs a QGuiApplication; create an offscreen one when run headless."""
    from PySide6.QtGui import QGuiApplication
    app = QGuiApplication.instance()
    if app is None:
        if not (os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY")):
            os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
        app = QGuiApplication([])
    return app


def render_pdf(html: str, out: Path, title: str = "") -> None:
    from PySide6.QtCore import QMarginsF, QSizeF
    from PySide6.QtGui import QFont, QPageLayout, QPageSize, QPdfWriter, QTextDocument
    ensure_gui_app()
    writer = QPdfWriter(str(out))
    writer.setPageSize(QPageSize(QPageSize.A4))
    # print_() lays the document out with its own 2 cm margins (and puts the page number in the bottom one),
    # so the writer adds none: 170 mm of usable width on A4.
    writer.setPageMargins(QMarginsF(0, 0, 0, 0), QPageLayout.Millimeter)
    writer.setResolution(300)
    writer.setTitle(title)
    writer.setCreator("NEXORIS Control Center")
    doc = QTextDocument()
    # DejaVu maps every glyph it draws back to Unicode, so hashes and references copy out of the PDF
    # exactly (Inter's contextual alternates, e.g. the hyphen between digits, extract as private-use codes).
    # No shaping for Latin text either: with ligatures "fi" would extract as U+FB01 and a search for
    # "file" in the PDF would miss it. (Font feature tags cannot be built in PySide6 6.8.)
    font = QFont("DejaVu Sans", 9)
    font.setStyleStrategy(QFont.PreferNoShaping)
    doc.setDefaultFont(font)
    doc.setDefaultStyleSheet(CSS)
    doc.setHtml(html)
    # print_() paginates with the writer's page rect and numbers the pages.
    doc.setPageSize(QSizeF())
    doc.print_(writer)


def generate(db: Database, project_id: int) -> Path:
    project = db.project(project_id)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    safe = "".join(ch if ch.isalnum() or ch in "-_" else "-" for ch in project["name"])[:60].strip("-") or "project"
    out = db.project_folder(project_id, "reports") / f"{safe}-{project['kind']}-report-{stamp}.pdf"
    render_pdf(build_html(db, project_id), out, title=f"{project['name']} — {KIND_TITLE[project['kind']]}")
    os.chmod(out, 0o600)
    db.add_report(project_id, out)
    db.add_evidence(project_id, out, f"Report {out.name}", kind="report")
    return out
