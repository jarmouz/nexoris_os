"""DFIR support: timeline import and allowlisted analysis launchers.

Analyses run unprivileged on evidence the case already holds (by evidence ID),
with fixed argv templates; the only parameters are validated integers (sector
offset) and choices from a list (Volatility plugin). Every output is hashed,
stored as evidence of kind "analysis", and an "analyzed" custody event is
appended to the source item naming the tool, its command and the output hash.
"""

from __future__ import annotations

import csv
import io
import os
import subprocess
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from nexoris_cc.db import Database, sha256_file
from nexoris_cc.scans import find_binary


class DfirError(ValueError):
    pass


# --- timelines -----------------------------------------------------------------
MACTIME_HEADER = ["Date", "Size", "Type", "Mode", "UID", "GID", "Meta", "File Name"]
PLASO_DYNAMIC_HEADER = ["datetime", "timestamp_desc", "source", "source_long", "message", "parser", "display_name", "tag"]
L2TCSV_HEADER = ["date", "time", "timezone", "MACB", "source", "sourcetype", "type", "user", "host", "short", "desc",
                 "version", "filename", "inode", "notes", "format", "extra"]
MAX_TIMELINE_ROWS = 500_000


def _iso(ts: str) -> str:
    """Normalise to 'YYYY-MM-DDTHH:MM:SSZ' (UTC) where possible; keep the original otherwise."""
    ts = ts.strip()
    for fmt in ("%Y-%m-%dT%H:%M:%SZ", "%Y-%m-%dT%H:%M:%S.%fZ", "%Y-%m-%dT%H:%M:%S%z", "%Y-%m-%dT%H:%M:%S.%f%z",
                "%Y-%m-%d %H:%M:%S", "%a %b %d %Y %H:%M:%S"):
        try:
            d = datetime.strptime(ts, fmt)
        except ValueError:
            continue
        if d.tzinfo is not None:
            d = d.astimezone(timezone.utc)
        return d.strftime("%Y-%m-%dT%H:%M:%SZ")
    return ts


def parse_timeline(path: Path) -> tuple[str, list[dict]]:
    """Return (format, events) for Sleuth Kit mactime CSV (-d -y), Plaso dynamic CSV or l2tcsv."""
    text = path.read_text(errors="replace")
    reader = csv.reader(io.StringIO(text))
    try:
        header = [h.strip() for h in next(reader)]
    except StopIteration:
        raise DfirError("empty file") from None
    events: list[dict] = []
    if header[:8] == MACTIME_HEADER:
        fmt, last_date = "mactime", ""
        for row in reader:
            if len(row) < 8:
                continue
            date = row[0].strip() or last_date        # mactime leaves the date blank when it repeats
            last_date = date
            events.append({"ts": _iso(date), "kind": row[2], "source": "filesystem",
                           "description": f"{row[2]} {row[3]} uid={row[4]} gid={row[5]} size={row[1]} inode={row[6]}",
                           "artifact": row[7]})
            if len(events) > MAX_TIMELINE_ROWS:
                raise DfirError(f"more than {MAX_TIMELINE_ROWS} rows; filter the timeline before importing")
    elif header[:5] == PLASO_DYNAMIC_HEADER[:5]:
        fmt = "plaso-dynamic"
        for row in reader:
            if len(row) < 5:
                continue
            r = dict(zip(header, row))
            events.append({"ts": _iso(r["datetime"]), "kind": r["timestamp_desc"], "source": r["source_long"] or r["source"],
                           "description": r["message"], "artifact": r.get("display_name", "")})
            if len(events) > MAX_TIMELINE_ROWS:
                raise DfirError(f"more than {MAX_TIMELINE_ROWS} rows; filter the timeline before importing")
    elif header[:4] == L2TCSV_HEADER[:4]:
        fmt = "l2tcsv"
        for row in reader:
            if len(row) < 13:
                continue
            r = dict(zip(header, row))
            try:
                d = datetime.strptime(f"{r['date']} {r['time']}", "%m/%d/%Y %H:%M:%S")
                ts = d.strftime("%Y-%m-%dT%H:%M:%S") + ("Z" if r["timezone"].upper() == "UTC" else f" {r['timezone']}")
            except ValueError:
                ts = f"{r['date']} {r['time']} {r['timezone']}"
            events.append({"ts": ts, "kind": r["MACB"], "source": r["sourcetype"] or r["source"],
                           "description": r["desc"] or r["short"], "artifact": r["filename"]})
            if len(events) > MAX_TIMELINE_ROWS:
                raise DfirError(f"more than {MAX_TIMELINE_ROWS} rows; filter the timeline before importing")
    else:
        raise DfirError("unrecognised timeline: expected mactime -d CSV, Plaso dynamic CSV or l2tcsv")
    return fmt, events


def import_timeline(db: Database, project_id: int, path: Path, evidence_id: int | None = None) -> tuple[str, int]:
    fmt, events = parse_timeline(Path(path))
    if evidence_id is None:
        evidence_id = db.add_evidence(project_id, path, f"Timeline {Path(path).name} ({fmt})", kind="analysis")
    db.add_timeline_events(project_id, events, evidence_id)
    return fmt, len(events)


# --- analysis launchers -------------------------------------------------------------
VOLATILITY_PLUGINS = ("windows.info", "windows.pslist", "windows.pstree", "windows.cmdline", "windows.netscan",
                      "windows.malfind", "linux.pslist", "linux.bash", "banners.Banners")


@dataclass(frozen=True)
class Analysis:
    id: str
    name: str
    binary: str
    tool_id: str
    description: str
    output_ext: str
    takes_offset: bool = False
    takes_plugin: bool = False


ANALYSES: tuple[Analysis, ...] = (
    Analysis("mmls", "Partition table (mmls)", "mmls", "sleuthkit", "Lists the partitions of a disk image.", "txt"),
    Analysis("fsstat", "File system details (fsstat)", "fsstat", "sleuthkit",
             "File system type, layout and metadata of one partition (sector offset from mmls).", "txt",
             takes_offset=True),
    Analysis("fls-timeline", "File system timeline (fls + mactime)", "fls", "sleuthkit",
             "Builds a MAC-time timeline of every file, including deleted entries, and imports it.", "csv",
             takes_offset=True),
    Analysis("volatility", "Memory analysis (Volatility 3)", "vol", "volatility3",
             "Runs one Volatility 3 plugin on a memory image; JSON output.", "json", takes_plugin=True),
    Analysis("exiftool", "Metadata (ExifTool)", "exiftool", "exiftool", "Extracts file metadata as JSON.", "json"),
)
ANALYSIS_BY_ID = {a.id: a for a in ANALYSES}


@dataclass
class PreparedAnalysis:
    project_id: int
    evidence_id: int
    analysis: Analysis
    commands: list[list[str]]       # run in order; the last one writes the output
    output: Path
    intermediate: Path | None = None


def prepare_analysis(db: Database, evidence_id: int, analysis_id: str, offset: int | None = None,
                     plugin: str | None = None, which=find_binary) -> PreparedAnalysis:
    analysis = ANALYSIS_BY_ID.get(analysis_id)
    if analysis is None:
        raise DfirError(f"unknown analysis {analysis_id!r}")
    ev = db.evidence_item(evidence_id)
    if ev is None:
        raise DfirError("no such evidence item")
    ok, why = db.verify_evidence_file(evidence_id)
    if not ok:
        raise DfirError(f"evidence #{evidence_id} fails verification ({why}); analyse a verified copy only")
    exe = which(analysis.binary)
    if exe is None:
        raise DfirError(f"{analysis.binary} is not installed; install '{analysis.tool_id}' from the Tool Manager")
    if offset is not None and (not isinstance(offset, int) or offset < 0 or offset > 2**40):
        raise DfirError("the sector offset must be a non-negative integer")
    if analysis.takes_plugin and plugin not in VOLATILITY_PLUGINS:
        raise DfirError(f"choose a Volatility plugin from: {', '.join(VOLATILITY_PLUGINS)}")
    src = ev["path"]
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    folder = db.project_folder(ev["project_id"], "analysis")
    out = folder / f"{stamp}-ev{evidence_id}-{analysis.id}{'-' + plugin if plugin else ''}.{analysis.output_ext}"
    off = ["-o", str(offset)] if offset else []
    intermediate = None
    if analysis.id == "mmls":
        commands = [[exe, src]]
    elif analysis.id == "fsstat":
        commands = [[exe, *off, src]]
    elif analysis.id == "fls-timeline":
        mactime = which("mactime")
        if mactime is None:
            raise DfirError("mactime is not installed (package sleuthkit)")
        intermediate = out.with_suffix(".body")
        commands = [[exe, "-r", "-m", "/", *off, src], [mactime, "-b", str(intermediate), "-d", "-y", "-z", "UTC"]]
    elif analysis.id == "volatility":
        commands = [[exe, "-q", "-r", "json", "-f", src, plugin]]
    else:  # exiftool
        commands = [[exe, "-json", "-n", src]]
    return PreparedAnalysis(ev["project_id"], evidence_id, analysis, commands, out, intermediate)


def run_analysis(db: Database, prepared: PreparedAnalysis, timeout: float | None = 3600) -> tuple[int, str]:
    """Run the commands, store the output as evidence, append custody. Returns (output evidence id, summary)."""
    outputs = [prepared.intermediate, prepared.output] if prepared.intermediate else [prepared.output]
    for cmd, dest in zip(prepared.commands, outputs):
        with open(dest, "wb") as fh:
            proc = subprocess.run(cmd, stdin=subprocess.DEVNULL, stdout=fh, stderr=subprocess.PIPE, timeout=timeout)
        os.chmod(dest, 0o600)
        if proc.returncode != 0:
            err = proc.stderr.decode(errors="replace").strip().splitlines()
            raise DfirError(f"{Path(cmd[0]).name} failed (exit {proc.returncode}): {err[-1] if err else 'no message'}")
    return record_analysis(db, prepared)


def record_analysis(db: Database, prepared: PreparedAnalysis) -> tuple[int, str]:
    """Register the finished output (also used by the GUI after QProcess runs)."""
    a = prepared.analysis
    out_id = db.add_evidence(prepared.project_id, prepared.output,
                             f"{a.name} of evidence #{prepared.evidence_id}", kind="analysis",
                             description=" ; ".join(" ".join(c) for c in prepared.commands))
    digest = db.evidence_item(out_id)["sha256"]
    actor = os.environ.get("USER") or str(os.getuid())
    db.add_custody_event(prepared.evidence_id, "analyzed", actor, "NEXORIS workstation",
                         f"{a.name}: {' ; '.join(' '.join(c) for c in prepared.commands)} -> evidence #{out_id} "
                         f"sha256={digest}")
    summary = f"output stored as evidence #{out_id}"
    if a.id == "fls-timeline":
        if prepared.intermediate and prepared.intermediate.is_file():
            db.add_evidence(prepared.project_id, prepared.intermediate,
                            f"Bodyfile of evidence #{prepared.evidence_id}", kind="analysis")
        fmt, n = import_timeline(db, prepared.project_id, prepared.output, evidence_id=out_id)
        summary += f"; {n} timeline events imported"
    return out_id, summary


def verify_all(db: Database, project_id: int) -> list[tuple[int, str, bool, str, bool, str]]:
    """(id, label, file ok, file detail, chain ok, chain detail) for every evidence item."""
    out = []
    for ev in db.evidence_items(project_id):
        f_ok, f_why = db.verify_evidence_file(ev["id"])
        c_ok, c_why = db.verify_custody_chain(ev["id"])
        out.append((ev["id"], ev["label"], f_ok, f_why, c_ok, c_why))
    db.log("evidence.verify_all", str(len(out)), project_id=project_id,
           failures=[o[0] for o in out if not (o[2] and o[4])])
    return out


__all__ = ["ANALYSES", "DfirError", "import_timeline", "parse_timeline", "prepare_analysis", "run_analysis",
           "record_analysis", "verify_all", "sha256_file"]
