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
                     "nexoris-control-center", "nexoris-hardening", "nexoris-branding", "nexoris-terminal",
                     "nexoris-installer"):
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


@pytest.mark.skipif(shutil.which("zsh") is None, reason="zsh not installed")
def test_zsh_environment_sources_cleanly(tmp_path):
    """Sourcing the NEXORIS zsh config and running the prompt hook must print nothing to stderr."""
    script = (f"source {REPO}/config/system/terminal/nexoris.zsh; _nexoris_precmd; "
              "NEXORIS_PROJECT=demo _nexoris_precmd; print -P \"$PROMPT\" >/dev/null")
    result = subprocess.run(["zsh", "-f", "-c", script], capture_output=True, text=True,
                            env={"HOME": str(tmp_path), "PATH": "/usr/bin:/bin", "TERM": "xterm-256color"})
    assert result.returncode == 0 and result.stderr == "", result.stderr


BOOT = LB / "config/bootloaders"


def test_bootloader_splash_is_nexoris_and_renders(tmp_path):
    svg = BOOT / "splash.svg"
    text = svg.read_text()
    assert "NEXORIS" in text
    # live-build fills @VERSION@ from the bootstrap's Debian os-release in the
    # binary stage, which would print the Debian version on a NEXORIS menu.
    assert "@" not in re.sub(r"<!--.*?-->", "", text, flags=re.S)
    rsvg = shutil.which("rsvg-convert")
    if not rsvg:
        pytest.skip("rsvg-convert (librsvg2-bin) not installed")
    out = tmp_path / "splash.png"
    subprocess.run([rsvg, "--width", "800", "--height", "600", str(svg), "-o", str(out)], check=True)
    assert out.read_bytes()[:8] == b"\x89PNG\r\n\x1a\n"


def test_bootloader_menus_use_nexoris_theme():
    theme = (BOOT / "grub-pc/live-theme/theme.txt").read_text()
    assert 'desktop-image: "../splash.png"' in theme
    assert "#00D4FF" in theme
    stdmenu = (BOOT / "syslinux_common/stdmenu.cfg").read_text()
    assert "menu background splash.png" in stdmenu
    assert "#ff00d4ff" in stdmenu


def test_initramfs_rebuild_hook_runs_after_packages():
    # packages.chroot .debs install in chroot_install-packages, AFTER chroot_linux-image
    # has already built the initrd. A late chroot hook must rebuild it, or the live
    # initrd ships without the NEXORIS Plymouth splash (validate-iso.sh checks this).
    hook = LB / "config/hooks/normal/0700-nexoris-initramfs.hook.chroot"
    assert hook.exists() and hook.stat().st_mode & 0o111
    body = hook.read_text()
    assert "update-initramfs -u" in body
    assert "plymouth-set-default-theme nexoris" in body
    # Must sort after the branding/identity hooks (05xx) so branding is already installed.
    assert hook.name > "0520"


def test_console_identity_hook():
    hook = LB / "config/hooks/normal/0520-nexoris-identity.hook.chroot"
    assert hook.stat().st_mode & 0o111
    assert "/etc/issue" in hook.read_text()
    verify = (LB / "config/hooks/normal/0900-nexoris-verify.hook.chroot").read_text()
    assert "/etc/issue" in verify


def test_identity_hook_rebuilds_etc_os_release(tmp_path):
    """live-build leaves a Debian /etc/os-release; the hook must replace it."""
    hook = (LB / "config/hooks/normal/0520-nexoris-identity.hook.chroot").read_text()
    (tmp_path / "usr/lib").mkdir(parents=True)
    (tmp_path / "etc").mkdir()
    (tmp_path / "usr/lib/os-release").write_text((REPO / "config/system/os/os-release").read_text())
    (tmp_path / "etc/os-release").write_text('NAME="Debian GNU/Linux"\nID=debian\nIMAGE_ID=live\nBUILD_ID=20260101T000000Z\n')
    script = hook.replace("/usr/lib/os-release", f"{tmp_path}/usr/lib/os-release") \
                 .replace("/etc/os-release", f"{tmp_path}/etc/os-release") \
                 .replace("/etc/issue", f"{tmp_path}/etc/issue")
    subprocess.run(["sh", "-e", "-c", script], check=True)
    result = (tmp_path / "etc/os-release").read_text()
    assert "ID=nexoris" in result and "ID=debian" not in result
    assert "IMAGE_ID=live" in result and "BUILD_ID=20260101T000000Z" in result
    assert (tmp_path / "etc/issue").read_text().startswith("NEXORIS OS")


def test_boot_label_hook_renames_entries(tmp_path):
    hook = LB / "config/hooks/normal/0600-nexoris-boot-labels.hook.binary"
    (tmp_path / "boot/grub").mkdir(parents=True)
    (tmp_path / "isolinux").mkdir()
    (tmp_path / "boot/grub/grub.cfg").write_text('menuentry "Live system (amd64)" --hotkey=l {\n}\n')
    (tmp_path / "isolinux/live.cfg").write_text("label live\n\tmenu label ^Live system (amd64)\n")
    subprocess.run(["sh", str(hook)], cwd=tmp_path, check=True)
    assert 'menuentry "NEXORIS OS Live (amd64)"' in (tmp_path / "boot/grub/grub.cfg").read_text()
    assert "^NEXORIS OS Live (amd64)" in (tmp_path / "isolinux/live.cfg").read_text()


def test_installer_pool_lists_are_split_by_firmware():
    """grub-efi-amd64 and grub-pc conflict: each must be downloaded by its own list."""
    efi = (LB / "config/package-lists/75-installer-pool-efi.list.binary").read_text()
    bios = (LB / "config/package-lists/76-installer-pool-bios.list.binary").read_text()
    strip = lambda t: {l.split("#")[0].strip() for l in t.splitlines()} - {""}  # noqa: E731
    assert strip(efi) == {"grub-efi"} and strip(bios) == {"grub-pc"}
