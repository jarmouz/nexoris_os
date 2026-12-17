import shutil
import subprocess
from pathlib import Path

import pytest

from nexoris_cc import dfir
from nexoris_cc.dfir import DfirError

SLEUTHKIT = all(shutil.which(b) for b in ("mmls", "fsstat", "fls", "mactime"))
MKFS = all(shutil.which(b) for b in ("mkfs.ext4", "debugfs", "sfdisk"))


@pytest.fixture
def case(db):
    return db.create_project("Case 2026-014", "dfir", client="Internal", authorized_by="Legal")


def make_disk_image(tmp_path: Path) -> Path:
    """8 MiB MBR disk, one ext4 partition at sector 2048 with two files, one of them deleted."""
    content = tmp_path / "content"
    (content / "home/alice").mkdir(parents=True)
    (content / "home/alice/notes.txt").write_text("meeting at 10\n")
    (content / "home/alice/exfil.zip").write_bytes(b"PK\x03\x04" + b"\0" * 2000)
    part = tmp_path / "part.img"
    subprocess.run(["mkfs.ext4", "-q", "-F", "-L", "CASEFS", "-d", str(content), str(part), "6M"], check=True,
                   env={"PATH": "/usr/sbin:/sbin:/usr/bin:/bin", "E2FSPROGS_FAKE_TIME": "1781000000"})
    subprocess.run(["debugfs", "-w", "-R", "rm /home/alice/exfil.zip", str(part)], check=True, capture_output=True)
    disk = tmp_path / "disk.img"
    with open(disk, "wb") as fh:
        fh.truncate(8 * 2**20)
    subprocess.run(["sfdisk", "-q", str(disk)], input="label: dos\nstart=2048, type=83\n", text=True, check=True)
    with open(disk, "r+b") as fh, open(part, "rb") as p:
        fh.seek(2048 * 512)
        fh.write(p.read())
    return disk


MACTIME_CSV = """Date,Size,Type,Mode,UID,GID,Meta,File Name
2026-06-01T08:00:00Z,14,macb,r/rrw-r--r--,1000,1000,12,/home/alice/notes.txt
,2004,m.c.,r/rrw-r--r--,1000,1000,13,/home/alice/exfil.zip (deleted)
2026-06-02T09:30:00Z,4096,.a..,d/drwxr-xr-x,0,0,2,/home
"""

PLASO_CSV = """datetime,timestamp_desc,source,source_long,message,parser,display_name,tag
2026-06-01T08:00:00.000000+00:00,Last Visited Time,WEBHIST,Chrome History,https://example.org visited,chrome_history,OS:/home/alice/.config/chromium/Default/History,-
2026-06-01T10:00:00.000000+02:00,Content Modification Time,FILE,File stat,/home/alice/notes.txt,filestat,OS:/home/alice/notes.txt,-
"""


def test_timeline_formats(db, case, tmp_path):
    f = tmp_path / "timeline.csv"
    f.write_text(MACTIME_CSV)
    fmt, n = dfir.import_timeline(db, case, f)
    assert (fmt, n) == ("mactime", 3)
    rows = db.timeline(case)
    assert rows[1]["ts"] == "2026-06-01T08:00:00Z"            # blank date carried forward
    assert rows[1]["artifact"] == "/home/alice/exfil.zip (deleted)"
    p = tmp_path / "plaso.csv"
    p.write_text(PLASO_CSV)
    assert dfir.import_timeline(db, case, p) == ("plaso-dynamic", 2)
    assert any(r["ts"] == "2026-06-01T08:00:00Z" and r["kind"] == "Content Modification Time" for r in db.timeline(case))
    assert [r["artifact"] for r in db.timeline(case, search="Chrome")][0].endswith("History")
    bad = tmp_path / "x.csv"
    bad.write_text("a,b,c\n1,2,3\n")
    with pytest.raises(DfirError, match="unrecognised"):
        dfir.import_timeline(db, case, bad)


def test_analysis_validation(db, case, tmp_path):
    f = tmp_path / "mem.raw"
    f.write_bytes(b"\0" * 100)
    eid = db.add_evidence(case, f, "memory")
    which = lambda name: "/usr/bin/" + name
    with pytest.raises(DfirError, match="choose a Volatility plugin"):
        dfir.prepare_analysis(db, eid, "volatility", plugin="windows.hashdump; rm -rf /", which=which)
    p = dfir.prepare_analysis(db, eid, "volatility", plugin="windows.pslist", which=which)
    assert p.commands == [["/usr/bin/vol", "-q", "-r", "json", "-f", db.evidence_item(eid)["path"], "windows.pslist"]]
    with pytest.raises(DfirError, match="non-negative integer"):
        dfir.prepare_analysis(db, eid, "fsstat", offset=-1, which=which)
    with pytest.raises(DfirError, match="is not installed"):
        dfir.prepare_analysis(db, eid, "mmls", which=lambda name: None)
    # Evidence that fails verification is not analysed.
    stored = Path(db.evidence_item(eid)["path"])
    stored.chmod(0o600)
    stored.write_bytes(b"changed")
    with pytest.raises(DfirError, match="fails verification"):
        dfir.prepare_analysis(db, eid, "mmls", which=which)


@pytest.mark.skipif(not (SLEUTHKIT and MKFS), reason="sleuthkit/e2fsprogs/sfdisk not installed")
def test_sleuthkit_on_a_real_disk_image(db, case, tmp_path):
    disk = make_disk_image(tmp_path)
    eid = db.add_evidence(case, disk, "Laptop disk image", location="evidence locker 3")

    out_id, _ = dfir.run_analysis(db, dfir.prepare_analysis(db, eid, "mmls"))
    table = Path(db.evidence_item(out_id)["path"]).read_text()
    assert "0000002048" in table and "Linux" in table

    out_id, _ = dfir.run_analysis(db, dfir.prepare_analysis(db, eid, "fsstat", offset=2048))
    assert "CASEFS" in Path(db.evidence_item(out_id)["path"]).read_text()

    out_id, summary = dfir.run_analysis(db, dfir.prepare_analysis(db, eid, "fls-timeline", offset=2048))
    assert "timeline events imported" in summary
    artifacts = {r["artifact"] for r in db.timeline(case)}
    assert "/home/alice/notes.txt" in artifacts
    assert any("exfil.zip" in a and "deleted" in a for a in artifacts)          # deleted file recovered by fls

    chain = db.custody_chain(eid)
    assert [c["action"] for c in chain] == ["acquired", "analyzed", "analyzed", "analyzed"]
    assert "fls -r -m /" in chain[-1]["note"] and "sha256=" in chain[-1]["note"]
    assert db.verify_custody_chain(eid) == (True, "chain intact")
    results = dfir.verify_all(db, case)
    assert results and all(r[2] and r[4] for r in results)
