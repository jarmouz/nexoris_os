"""Security tests for the privileged helper (run unprivileged, in --dry-run mode)."""

from pathlib import Path

import pytest

from conftest import REPO

CATALOG = REPO / "tools/catalog"


def run(helper, *args, catalog=CATALOG):
    return helper.main(list(args), catalog_dir=catalog)


def test_dry_run_builds_exact_argv(helper, capsys):
    assert run(helper, "--dry-run", "apt-install", "nmap", "sqlmap") == 0
    assert capsys.readouterr().out.strip() == "apt-get install -y -- nmap sqlmap"


def test_upgrade_and_remove_argv(helper, capsys):
    assert run(helper, "--dry-run", "apt-upgrade", "yara") == 0
    assert "--only-upgrade -- yara" in capsys.readouterr().out
    assert run(helper, "--dry-run", "apt-remove", "yara") == 0
    assert capsys.readouterr().out.strip() == "apt-get remove -y -- yara"


@pytest.mark.parametrize("pkg", [
    "vim",                      # valid Debian package, not in catalog
    "openssh-server",           # never installable through the helper
    "nmap;id", "nmap && id", "$(id)", "`id`", "../../etc/passwd", "-o=APT::Foo", "--allow-unauthenticated",
    "NMAP", "n", "a" * 200,
])
def test_rejects_packages_outside_catalog_or_malformed(helper, pkg, capsys):
    assert run(helper, "--dry-run", "apt-install", pkg) == helper.EXIT_REFUSED
    assert "refused" in capsys.readouterr().err


def test_rejects_unknown_actions_and_arguments(helper):
    assert run(helper, "shell", "id") == helper.EXIT_USAGE
    assert run(helper) == helper.EXIT_USAGE
    assert run(helper, "--dry-run", "firewall-status", "extra") == helper.EXIT_REFUSED
    assert run(helper, "--dry-run", "apt-install") == helper.EXIT_REFUSED


def test_status_actions_build_fixed_argv(helper, capsys):
    cases = {
        "firewall-status": "nft list ruleset",
        "apparmor-status": "aa-status --json",
        "integrity-check": "aide --check --config /etc/aide/aide.conf",
        "integrity-init": "aideinit --yes --force",
        "audit-status": "auditctl -s",
    }
    for action, expected in cases.items():
        assert run(helper, "--dry-run", action) == 0
        assert capsys.readouterr().out.strip() == expected


@pytest.mark.parametrize("action", ["integrity-check", "integrity-init", "audit-status"])
def test_status_actions_take_no_arguments(helper, action):
    assert run(helper, "--dry-run", action, "extra") == helper.EXIT_REFUSED


def test_too_many_packages(helper):
    pkgs = sorted(helper.allowed_packages(CATALOG))[: helper.MAX_PACKAGES + 1]
    assert len(pkgs) == helper.MAX_PACKAGES + 1
    assert run(helper, "--dry-run", "apt-install", *pkgs) == helper.EXIT_REFUSED


def test_missing_catalog_fails_closed(helper, tmp_path):
    assert run(helper, "--dry-run", "apt-install", "nmap", catalog=tmp_path) == helper.EXIT_REFUSED


def test_allowlist_matches_catalog(helper, catalog):
    assert helper.allowed_packages(CATALOG) == catalog.allowed_apt_packages()


@pytest.mark.parametrize("plan, refused", [
    (["yara"], False),
    (["yara", "libyara10"], False),
    (["docker.io", "sudo"], True),
    (["wireshark", "plasma-desktop"], True),
    (["foo", "nexoris-control-center"], True),
    (["foo", "linux-image-6.12.0-1-amd64"], True),
    (["yara"] + [f"lib{i}" for i in range(30)], True),   # too much collateral
])
def test_removal_safety(helper, plan, refused):
    if refused:
        with pytest.raises(helper.Refused):
            helper.check_removal([plan[0]], plan)
    else:
        helper.check_removal([plan[0]], plan)


def test_helper_runs_in_isolated_mode():
    first = (REPO / "applications/nexoris-control-center/helper/nexoris-helper").read_text().splitlines()[0]
    assert first == "#!/usr/bin/python3 -I"


def test_helper_has_no_shell_usage():
    src = (REPO / "applications/nexoris-control-center/helper/nexoris-helper").read_text()
    assert "shell=True" not in src and "os.system" not in src and "os.popen" not in src
