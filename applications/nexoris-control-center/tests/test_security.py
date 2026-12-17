"""Unit tests for the security-status command builders and output parsers."""

import pytest

from nexoris_cc import security


def test_helper_command_is_fixed_argv():
    fw = security.helper_command("firewall-status")
    assert fw[0] == "pkexec" and fw[-1] == "firewall-status" and fw[1].endswith("nexoris-helper")
    chk = security.helper_command("integrity-check")
    assert chk[0] == "pkexec" and chk[-1] == "integrity-check" and len(chk) == 3


def test_helper_command_rejects_unknown():
    with pytest.raises(ValueError):
        security.helper_command("rm-rf")


def test_parse_apparmor_counts_modes():
    j = '{"profiles": {"a": "enforce", "b": "enforce", "c": "complain"}, "processes": {"a": [1, 2]}}'
    s = security.parse_apparmor(j)
    assert s.loaded and s.profiles == 3 and s.enforce == 2 and s.complain == 1 and s.processes == 2


def test_parse_apparmor_bad_json():
    s = security.parse_apparmor("not json")
    assert not s.loaded and s.profiles == 0


def test_parse_integrity_clean():
    r = security.parse_integrity("AIDE found NO differences between database and filesystem. Looks okay!!")
    assert r.ran and not r.differences


def test_parse_integrity_changes():
    out = ("AIDE found differences between database and filesystem!!\n"
           "  Total number of entries:\t3\n  Added entries:\t1\n  Removed entries:\t0\n  Changed entries:\t2\n")
    r = security.parse_integrity(out)
    assert r.ran and r.differences and "changed" in r.summary and "added" in r.summary


def test_parse_integrity_no_db():
    r = security.parse_integrity("Couldn't open file /var/lib/aide/aide.db for reading")
    assert not r.differences and "baseline" in r.summary.lower()


def test_parse_audit_enabled():
    enabled, summary = security.parse_audit("enabled 1\nfailure 1\nbacklog_limit 8192\n")
    assert enabled and "enabled" not in summary and "backlog_limit 8192" in summary
    assert security.parse_audit("enabled 0\n")[0] is False


def test_auto_updates_reads_config(tmp_path):
    (tmp_path / "20nexoris-auto-upgrades").write_text(
        'APT::Periodic::Update-Package-Lists "1";\nAPT::Periodic::Unattended-Upgrade "1";\n')
    on, detail = security.auto_updates_enabled(tmp_path)
    assert on and "unattended upgrades: on" in detail


def test_auto_updates_absent(tmp_path):
    on, detail = security.auto_updates_enabled(tmp_path)
    assert not on and "not configured" in detail
