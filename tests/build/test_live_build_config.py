"""Static checks of the live-build tree, profiles and build scripts."""

import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

REPO = Path(__file__).resolve().parents[2]
LB = REPO / "build/live-build"
NAME = re.compile(r"^[a-z0-9][a-z0-9+.\-]+$")


def list_entries():
    for lst in sorted((LB / "config/package-lists").glob("*.list.chroot")):
        for line in lst.read_text().splitlines():
            pkg = line.split("#")[0].strip()
            if pkg:
                yield lst.name, pkg


def test_package_list_names_are_valid_and_unique():
    seen = {}
    for lst, pkg in list_entries():
        assert NAME.match(pkg), f"{lst}: {pkg!r}"
        assert pkg not in seen, f"{pkg} listed in {seen.get(pkg)} and {lst}"
        seen[pkg] = lst


def test_no_ssh_server_or_risky_defaults():
    pkgs = {p for _, p in list_entries()}
    assert "openssh-server" not in pkgs
    assert "telnetd" not in pkgs


def test_required_components_present():
    pkgs = {p for _, p in list_entries()}
    for required in ("kde-plasma-desktop", "sddm", "calamares", "nftables", "apparmor", "auditd", "zsh",
                     "podman", "open-vm-tools", "shim-signed", "grub-efi-amd64-signed", "live-boot",
                     "nexoris-control-center", "nexoris-hardening", "nexoris-branding", "nexoris-terminal"):
        assert required in pkgs, required


@pytest.mark.parametrize("script", sorted((LB / "auto").iterdir()) + sorted((LB / "config/hooks/normal").glob("*")))
def test_shell_scripts_parse_and_are_executable(script):
    assert script.stat().st_mode & 0o111, f"{script} not executable"
    subprocess.run(["sh", "-n", str(script)], check=True)


def test_profiles_are_nested_and_core_is_passive():
    sys.path.insert(0, str(REPO / "scripts/build"))
    from gen_tool_lists import packages_for

    core, offensive, professional = (set(packages_for(p)) for p in ("core", "offensive", "professional"))
    assert core < offensive <= professional
    from nexoris_cc.catalog import load_catalog
    catalog = load_catalog(REPO / "tools/catalog")
    risky = {p for t in catalog if t.risk in ("intrusive", "exploit") for p in t.apt_packages}
    assert not (core & risky), core & risky


def test_profiles_never_include_non_debian_tools():
    sys.path.insert(0, str(REPO / "scripts/build"))
    from gen_tool_lists import packages_for
    from nexoris_cc.catalog import load_catalog
    catalog = load_catalog(REPO / "tools/catalog")
    apt_pkgs = catalog.allowed_apt_packages()
    for p in ("core", "offensive", "professional"):
        assert set(packages_for(p)) <= apt_pkgs


def test_iso_volume_label_fits_iso9660_limit():
    profiles = yaml.safe_load((LB / "profiles.yaml").read_text())
    for profile in profiles:
        assert len(f"NEXORIS 1.0 {profile}") <= 32


@pytest.mark.skipif(shutil.which("shellcheck") is None, reason="shellcheck not installed")
def test_shellcheck_build_and_validation_scripts():
    scripts = [REPO / "scripts/build/build-iso.sh", REPO / "scripts/validation/validate-iso.sh",
               REPO / "scripts/installation/install-build-deps.sh", REPO / "config/system/terminal/nexoris-banner",
               *sorted((LB / "config/hooks/normal").glob("*")), *sorted((LB / "auto").iterdir()),
               *sorted((REPO / "containers/lab").glob("*.sh"))]
    scripts = [s for s in scripts if s.exists()]
    result = subprocess.run(["shellcheck", "-S", "warning", "-s", "sh", "-e", "SC3040,SC3043", *map(str, scripts)],
                            capture_output=True, text=True)
    bash_scripts = [s for s in scripts if s.read_text().startswith("#!/bin/bash")]
    result_bash = subprocess.run(["shellcheck", "-S", "warning", *map(str, bash_scripts)], capture_output=True, text=True)
    assert result_bash.returncode == 0, result_bash.stdout
    posix = [s for s in scripts if s not in bash_scripts]
    result_sh = subprocess.run(["shellcheck", "-S", "warning", "-s", "sh", *map(str, posix)], capture_output=True, text=True)
    assert result_sh.returncode == 0, result_sh.stdout


def test_tool_matrix_document_is_current():
    result = subprocess.run([sys.executable, str(REPO / "scripts/docs/gen_tool_matrix.py"), "--check"])
    assert result.returncode == 0, "run scripts/docs/gen_tool_matrix.py and commit the result"


def test_no_contrib_archive_area():
    """contrib's firmware-*-installer packages fetch blobs from third-party hosts during the build."""
    config = (LB / "auto/config").read_text()
    assert '--archive-areas "main non-free-firmware"' in config
