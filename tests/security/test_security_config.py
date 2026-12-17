"""Checks of the hardening configuration shipped by nexoris-hardening."""

import re
import shutil
import subprocess
import xml.etree.ElementTree as ET
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
SEC = REPO / "config/security"


def test_nftables_default_deny_inbound():
    rules = (SEC / "nftables/nexoris.nft").read_text()
    assert re.search(r"hook input priority filter; policy drop;", rules)
    assert re.search(r"hook forward priority filter; policy drop;", rules)
    assert "flush ruleset" not in rules.split("#")[0] or "flush ruleset\n" not in rules  # keeps Docker/Podman tables
    assert "delete table inet nexoris" in rules
    # The lab bridge is fenced in both directions.
    assert 'iifname $LAB_IFACES drop' in rules and 'oifname $LAB_IFACES drop' in rules


@pytest.mark.skipif(shutil.which("nft") is None, reason="nft not installed")
def test_nftables_syntax(tmp_path):
    Path("/etc/nexoris/nftables.d").mkdir(parents=True, exist_ok=True) if Path("/etc").stat().st_uid == 0 else None
    result = subprocess.run(["nft", "-c", "-f", str(SEC / "nftables/nexoris.nft")], capture_output=True, text=True)
    if "Operation not permitted" in result.stderr:
        pytest.skip("nft -c needs CAP_NET_ADMIN")
    assert result.returncode == 0, result.stderr


def test_sysctl_file_format():
    keys = set()
    for line in (SEC / "sysctl/90-nexoris-hardening.conf").read_text().splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        key, sep, value = line.partition("=")
        assert sep and re.match(r"^[a-z0-9_.]+$", key.strip()) and value.strip(), line
        keys.add(key.strip())
    assert {"kernel.kptr_restrict", "kernel.dmesg_restrict", "net.ipv4.tcp_syncookies",
            "kernel.unprivileged_bpf_disabled", "fs.protected_symlinks"} <= keys
    # Must not break assessment tooling.
    assert "net.ipv4.ip_forward" not in keys


def test_ssh_hardening():
    conf = (SEC / "ssh/50-nexoris.conf").read_text()
    for directive in ("PermitRootLogin no", "PasswordAuthentication no", "X11Forwarding no"):
        assert directive in conf


@pytest.mark.skipif(shutil.which("sshd") is None and not Path("/usr/sbin/sshd").exists(), reason="sshd not installed")
def test_sshd_accepts_config(tmp_path):
    cfg = tmp_path / "sshd_config"
    key = tmp_path / "hostkey"
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(key)], check=True)
    cfg.write_text(f"HostKey {key}\n" + (SEC / "ssh/50-nexoris.conf").read_text())
    result = subprocess.run(["/usr/sbin/sshd", "-t", "-f", str(cfg)], capture_output=True, text=True)
    assert result.returncode == 0, result.stderr


def test_audit_rules_watch_privileged_paths():
    rules = (SEC / "audit/50-nexoris.rules").read_text()
    for path in ("/etc/sudoers", "/usr/libexec/nexoris/nexoris-helper", "/usr/share/nexoris/catalog/", "/etc/shadow"):
        assert f"-w {path} " in rules


def test_module_blacklist_keeps_forensics_and_assessment_needs():
    text = (SEC / "modprobe/nexoris-blacklist.conf").read_text()
    blocked = {l.split()[1] for l in text.splitlines() if l.startswith("install ")}
    assert {"dccp", "rds", "tipc"} <= blocked
    assert not blocked & {"sctp", "can", "hfsplus", "udf", "jffs2", "cramfs", "vfat", "ntfs3", "exfat"}


def test_unattended_upgrades_security_only():
    text = (SEC / "apt/50nexoris-unattended-upgrades").read_text()
    assert "Debian-Security" in text and "Automatic-Reboot \"false\"" in text
    assert "updates" not in text.split("Origins-Pattern")[1].split("}")[0].replace("-security", "")


def test_polkit_policy_requires_admin_auth():
    tree = ET.parse(REPO / "applications/nexoris-control-center/data/org.nexoris.helper.policy")
    actions = tree.getroot().findall("action")
    assert len(actions) == 1
    d = actions[0].find("defaults")
    assert d.find("allow_any").text == "no"
    assert d.find("allow_inactive").text == "no"
    assert d.find("allow_active").text in ("auth_admin", "auth_admin_keep")
    exec_path = [a.text for a in actions[0].findall("annotate") if a.get("key") == "org.freedesktop.policykit.exec.path"]
    assert exec_path == ["/usr/libexec/nexoris/nexoris-helper"]
