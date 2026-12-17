"""These tests read the real system they run on; they assert structure and sanity, not values."""

from nexoris_cc import sysinfo, toolstatus


def test_snapshot_is_real_and_sane():
    snap = sysinfo.snapshot(include_slow=False)
    assert 0 <= snap.cpu_percent <= 100
    assert snap.cpu_count >= 1
    assert snap.mem_total > 0 and 0 < snap.mem_used <= snap.mem_total
    assert snap.disks and all(0 <= d[3] <= 100 for d in snap.disks)
    assert any(i.kind == "loopback" for i in snap.interfaces)
    assert snap.uptime_s > 0
    assert snap.firewall.ok in (True, False, None)
    assert snap.updates.label == "Not checked"


def test_unknown_is_reported_not_faked(monkeypatch):
    monkeypatch.setattr(sysinfo.shutil, "which", lambda b: None)
    assert sysinfo.firewall_status().ok is None
    assert sysinfo.pending_updates().ok is None


def test_human_formatting():
    assert sysinfo.human_bytes(512) == "512 B"
    assert sysinfo.human_bytes(1536) == "1.5 KiB"
    assert sysinfo.human_bytes(5 * 1024**3) == "5.0 GiB"
    assert sysinfo.human_duration(59) == "0m"
    assert sysinfo.human_duration(3 * 86400 + 7200) == "3d 2h"


def test_dpkg_detection_of_always_present_package():
    found = toolstatus.dpkg_status(["dpkg", "definitely-not-a-package-xyz"])
    assert "dpkg" in found and found["dpkg"]
    assert "definitely-not-a-package-xyz" not in found


def test_binary_detection_in_user_bin_dirs(catalog, monkeypatch, tmp_path):
    monkeypatch.setattr(toolstatus.paths, "user_bin_dirs", lambda: [tmp_path])
    monkeypatch.setattr(toolstatus.shutil, "which", lambda b: None)
    tool = catalog.get("nuclei")
    assert not toolstatus.detect(tool).installed
    exe = tmp_path / "nuclei"
    exe.write_text("#!/bin/sh\n")
    exe.chmod(0o755)
    # A file with the right name is not enough: its Go build information must name the catalog package.
    monkeypatch.setattr(toolstatus, "_go_build_info", lambda b: ("", ""))
    assert not toolstatus.detect(tool).installed
    monkeypatch.setattr(toolstatus, "_go_build_info",
                        lambda b: ("github.com/projectdiscovery/nuclei/v3/cmd/nuclei", "v3.11.1"))
    st = toolstatus.detect(tool)
    assert st.installed and str(exe) in st.detail and st.version == "v3.11.1"


def test_go_tool_name_collision_is_not_detected(catalog, monkeypatch, tmp_path):
    """Debian's python3-httpx ships /usr/bin/httpx; it is not ProjectDiscovery's httpx."""
    other = tmp_path / "usr-bin-httpx"
    other.write_text("#!/usr/bin/python3\n")
    other.chmod(0o755)
    monkeypatch.setattr(toolstatus.paths, "user_bin_dirs", lambda: [tmp_path / "empty"])
    monkeypatch.setattr(toolstatus.shutil, "which", lambda b: str(other) if b == "httpx" else None)
    monkeypatch.setattr(toolstatus, "_go_build_info", lambda b: ("", ""))
    assert not toolstatus.detect(catalog.get("pd-httpx")).installed


def test_detect_all_covers_catalog(catalog):
    status = toolstatus.detect_all(catalog)
    assert set(status) == set(catalog.tools)
