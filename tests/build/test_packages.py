"""Build the NEXORIS .deb packages and inspect their contents, metadata and reproducibility."""

import hashlib
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
pytestmark = pytest.mark.skipif(shutil.which("dpkg-deb") is None, reason="dpkg-deb not available")


@pytest.fixture(scope="module")
def debs(tmp_path_factory):
    out = tmp_path_factory.mktemp("debs")
    env = dict(os.environ, SOURCE_DATE_EPOCH="1767225600", QT_QPA_PLATFORM="offscreen")
    subprocess.run([sys.executable, str(REPO / "scripts/packaging/build_debs.py"), "--out", str(out)], check=True, env=env)
    return {p.name.split("_")[0]: p for p in out.glob("*.deb")}


def contents(deb):
    out = subprocess.run(["dpkg-deb", "-c", str(deb)], capture_output=True, text=True, check=True).stdout
    entries = {}
    for line in out.splitlines():
        name = line.split(" -> ")[0].split()[-1]   # symlinks are listed as "path -> target"
        entries[name.lstrip(".")] = line.split()[:2]
    return entries


def field(deb, name):
    return subprocess.run(["dpkg-deb", "-f", str(deb), name], capture_output=True, text=True, check=True).stdout.strip()


def test_all_packages_built(debs):
    assert set(debs) == {"nexoris-control-center", "nexoris-branding", "nexoris-hardening", "nexoris-terminal",
                         "nexoris-installer"}


def test_control_center_contents(debs):
    files = contents(debs["nexoris-control-center"])
    perms, owner = files["/usr/libexec/nexoris/nexoris-helper"]
    assert perms == "-rwxr-xr-x" and owner == "root/root"
    for f in ("/usr/bin/nexoris-control-center", "/usr/bin/nexoris-scope",
              "/usr/bin/nexoris-lab", "/usr/bin/nexoris-lab-vm",
              "/usr/share/polkit-1/actions/org.nexoris.helper.policy",
              "/usr/share/applications/org.nexoris.ControlCenter.desktop",
              "/usr/lib/python3/dist-packages/nexoris_cc/app.py", "/usr/share/nexoris/catalog/redteam.yaml",
              "/usr/share/nexoris/lab/apps/juice-shop.yaml", "/usr/share/nexoris/lab/apps/ad-lab.yaml",
              "/usr/share/nexoris/lab/probe.yaml",
              "/usr/share/nexoris/lab/build/samba-ad/Containerfile",
              "/usr/share/nexoris/lab/build/samba-ad/entrypoint.sh",
              "/usr/share/nexoris/icons/nav/lab.svg"):
        assert f in files, f
    assert all(owner == "root/root" for _, owner in files.values())
    assert not any("__pycache__" in f for f in files)
    assert all(not p.startswith("-") or p[5] != "w" and p[8] != "w" for p, _ in files.values())  # nothing g/o-writable
    deps = field(debs["nexoris-control-center"], "Depends")
    assert "python3-pyside6.qtwidgets" in deps and "pkexec" in deps


def test_hardening_conffiles(debs):
    deb = debs["nexoris-hardening"]
    with_conffiles = subprocess.run(["dpkg-deb", "--ctrl-tarfile", str(deb)], capture_output=True, check=True).stdout
    import io
    import tarfile
    tar = tarfile.open(fileobj=io.BytesIO(with_conffiles))
    conffiles = tar.extractfile("./conffiles").read().decode().split()
    assert "/etc/nexoris/nftables.nft" in conffiles
    assert "/usr/lib/systemd/system/nftables.service.d/50-nexoris.conf" in contents(deb)
    assert "/etc/apparmor.d/usr.libexec.nexoris.nexoris-helper" in conffiles
    assert "/etc/aide/aide.conf.d/50-nexoris.conf" in conffiles
    assert "/etc/lynis/custom.prf" in conffiles


def test_hardening_security_files_and_postinst(debs):
    import io
    import tarfile
    deb = debs["nexoris-hardening"]
    files = contents(deb)
    for f in ("/etc/apparmor.d/usr.libexec.nexoris.nexoris-helper",
              "/etc/aide/aide.conf.d/50-nexoris.conf",
              "/usr/lib/systemd/system/nexoris-aide-init.service",
              "/etc/lynis/custom.prf"):
        assert f in files, f
    ctrl = subprocess.run(["dpkg-deb", "--ctrl-tarfile", str(deb)], capture_output=True, check=True).stdout
    postinst = tarfile.open(fileobj=io.BytesIO(ctrl)).extractfile("./postinst").read().decode()
    assert "nexoris-aide-init.service" in postinst
    assert "apparmor_parser -r" in postinst
    assert "/sys/kernel/security/apparmor" in postinst


def test_hardening_ships_archive_keyring_and_disabled_source(debs, tmp_path):
    import io
    import tarfile
    deb = debs["nexoris-hardening"]
    files = contents(deb)
    keyring = "/usr/share/keyrings/nexoris-archive-keyring.gpg"
    source = "/etc/apt/sources.list.d/nexoris.sources"
    assert keyring in files and source in files

    # The deb822 source is admin-editable config; the archive key is a managed
    # package file, never a conffile (so an upgrade can rotate the key).
    ctrl = subprocess.run(["dpkg-deb", "--ctrl-tarfile", str(deb)], capture_output=True, check=True).stdout
    conffiles = tarfile.open(fileobj=io.BytesIO(ctrl)).extractfile("./conffiles").read().decode().split()
    assert source in conffiles
    assert keyring not in conffiles

    root = tmp_path / "x"
    subprocess.run(["dpkg-deb", "-x", str(deb), str(root)], check=True)
    key = (root / keyring.lstrip("/")).read_bytes()
    # Dearmored (binary) OpenPGP public-key packet, not ASCII-armored text.
    assert key[0] in (0x98, 0x99), "keyring must be binary-dearmored, not armored"
    if shutil.which("gpg"):
        out = subprocess.run(["gpg", "--no-default-keyring", "--keyring",
                              str(root / keyring.lstrip("/")), "--list-keys"],
                             capture_output=True, text=True)
        assert "pub" in out.stdout

    src = (root / source.lstrip("/")).read_text()
    fields = dict(line.split(":", 1) for line in src.splitlines()
                  if ":" in line and not line.startswith("#"))
    assert fields["Types"].strip() == "deb"
    assert fields["Enabled"].strip() == "no"          # ships disabled until hosted
    assert fields["Suites"].strip() == "stable"       # matches build_apt_repo.py default
    assert fields["Signed-By"].strip() == keyring     # verified against this keyring only


def test_branding_diverts_os_release(debs):
    import io
    import tarfile
    ctrl = subprocess.run(["dpkg-deb", "--ctrl-tarfile", str(debs["nexoris-branding"])], capture_output=True,
                          check=True).stdout
    preinst = tarfile.open(fileobj=io.BytesIO(ctrl)).extractfile("./preinst").read().decode()
    assert "dpkg-divert --package nexoris-branding --add --rename" in preinst
    files = contents(debs["nexoris-branding"])
    assert "/usr/lib/os-release" in files
    assert "/usr/share/wallpapers/Nexoris/contents/images/3840x2160.png" in files


def test_builds_are_reproducible(debs, tmp_path):
    env = dict(os.environ, SOURCE_DATE_EPOCH="1767225600", QT_QPA_PLATFORM="offscreen")
    subprocess.run([sys.executable, str(REPO / "scripts/packaging/build_debs.py"), "--out", str(tmp_path),
                    "nexoris-control-center", "nexoris-hardening", "nexoris-terminal"], check=True, env=env)
    for name in ("nexoris-control-center", "nexoris-hardening", "nexoris-terminal"):
        a = hashlib.sha256(debs[name].read_bytes()).hexdigest()
        b = hashlib.sha256(next(tmp_path.glob(f"{name}_*.deb")).read_bytes()).hexdigest()
        assert a == b, f"{name} is not reproducible"


@pytest.mark.skipif(os.geteuid() != 0, reason="needs root for dpkg --root install test")
def test_control_center_installs_into_scratch_root(debs, tmp_path):
    """Unpack (not configure) into a scratch admindir to prove the archive is well-formed."""
    root = tmp_path / "root"
    (root / "var/lib/dpkg/updates").mkdir(parents=True)
    (root / "var/lib/dpkg/info").mkdir(parents=True)
    (root / "var/lib/dpkg/status").write_text("")
    result = subprocess.run(["dpkg", "--root", str(root), "--force-depends", "--force-script-chrootless",
                             "--unpack", str(debs["nexoris-control-center"])], capture_output=True, text=True)
    assert result.returncode == 0, result.stderr
    assert (root / "usr/libexec/nexoris/nexoris-helper").exists()


def test_svg_rasteriser_keeps_transparency(tmp_path):
    pytest.importorskip("PySide6.QtSvg")
    # In a child process: render_png creates a QGuiApplication, and a Qt
    # application object in this process would break the QApplication-based
    # GUI tests that run later in the same session.
    out = tmp_path / "mark.png"
    code = (
        "import sys; sys.path.insert(0, sys.argv[1]);"
        "from build_debs import render_png; from pathlib import Path;"
        "render_png(Path(sys.argv[2]), Path(sys.argv[3]), 256, 256);"
        "from PySide6.QtGui import QImage; img = QImage(sys.argv[3]);"
        "print((img.pixel(2, 2) >> 24) & 0xFF, (img.pixel(128, 128) >> 24) & 0xFF)"
    )
    env = dict(os.environ, QT_QPA_PLATFORM="offscreen")
    res = subprocess.run([sys.executable, "-c", code, str(REPO / "scripts/packaging"),
                          str(REPO / "config/branding/logo/nexoris-mark.svg"), str(out)],
                         capture_output=True, text=True, env=env, check=True)
    corner, centre = map(int, res.stdout.split())
    assert corner == 0       # transparent corner, not uninitialised memory
    assert centre == 0xFF    # opaque centre


def test_branding_ships_nexoris_global_theme(debs, tmp_path):
    files = contents(debs["nexoris-branding"])
    lnf = "/usr/share/plasma/look-and-feel/org.nexoris.desktop"
    for rel in ("metadata.json", "contents/defaults", "contents/layouts/org.kde.plasma.desktop-layout.js",
                "contents/previews/preview.png"):
        mode = files[f"{lnf}/{rel}"][0]
        # KPackage rejects files that resolve outside the package: no symlinks.
        assert mode.startswith("-"), f"{rel} must be a regular file, got {mode}"
    subprocess.run(["dpkg-deb", "-x", str(debs["nexoris-branding"]), str(tmp_path)], check=True)
    import json
    meta = json.loads((tmp_path / lnf.lstrip("/") / "metadata.json").read_text())
    assert meta["KPackageStructure"] == "Plasma/LookAndFeel"
    assert meta["KPlugin"]["Id"] == "org.nexoris.desktop"
    defaults = (tmp_path / lnf.lstrip("/") / "contents/defaults").read_text()
    assert "Image=Nexoris" in defaults and "ColorScheme=Nexoris" in defaults
    kdeglobals = (tmp_path / "etc/xdg/kdeglobals").read_text()
    assert "LookAndFeelPackage=org.nexoris.desktop" in kdeglobals
    # The wallpaper package the theme names must exist.
    assert (tmp_path / "usr/share/wallpapers/Nexoris/metadata.json").exists()


def test_branding_ships_initramfs_plymouth_hook(debs, tmp_path):
    # The live initrd must carry the NEXORIS Plymouth theme regardless of which
    # theme happens to be the default when update-initramfs runs (live-build
    # defers the branding package's trigger). A dedicated initramfs-tools hook
    # copies the theme in directly; validate-iso.sh checks the result in the ISO.
    files = contents(debs["nexoris-branding"])
    hook = "/usr/share/initramfs-tools/hooks/nexoris-plymouth"
    assert hook in files, "initramfs hook missing from nexoris-branding"
    assert files[hook][0].startswith("-rwxr-xr-x"), f"hook must be executable, got {files[hook][0]}"
    subprocess.run(["dpkg-deb", "-x", str(debs["nexoris-branding"]), str(tmp_path)], check=True)
    body = (tmp_path / hook.lstrip("/")).read_text()
    # Copies the theme tree and makes NEXORIS the default inside the image.
    assert "/usr/share/plymouth/themes/nexoris" in body
    assert "default.plymouth" in body
    # Must parse as POSIX sh.
    subprocess.run(["sh", "-n", str(tmp_path / hook.lstrip("/"))], check=True)


INSTALLER_CFG = "/usr/share/nexoris/installer"


@pytest.fixture(scope="module")
def installer_root(debs, tmp_path_factory):
    root = tmp_path_factory.mktemp("installer")
    subprocess.run(["dpkg-deb", "-x", str(debs["nexoris-installer"]), str(root)], check=True)
    return root / INSTALLER_CFG.lstrip("/")


def test_installer_config_is_self_contained(debs, installer_root):
    import yaml
    files = contents(debs["nexoris-installer"])
    # calamares -c reads QML from <config>/qml: it must link to Calamares' QML directory.
    assert files[f"{INSTALLER_CFG}/qml"][0].startswith("l")
    settings = yaml.safe_load((installer_root / "settings.conf").read_text())
    assert settings["branding"] == "nexoris"
    assert (installer_root / "branding/nexoris/branding.desc").exists()
    branding = yaml.safe_load((installer_root / "branding/nexoris/branding.desc").read_text())
    for image in branding["images"].values():
        assert (installer_root / "branding/nexoris" / image).read_bytes()[:4] == b"\x89PNG"
    assert (installer_root / "branding/nexoris" / branding["slideshow"]).exists()
    assert "Debian" not in branding["strings"]["productName"]
    # Every installed module configuration parses as YAML.
    for conf in (installer_root / "modules").glob("*.conf"):
        yaml.safe_load(conf.read_text())
    # Every exec/show step must exist as a module somewhere Calamares looks.
    steps = {m for phase in settings["sequence"] for mods in phase.values() for m in mods}
    assert {"partition", "users", "unpackfs", "bootloader", "packages"} <= steps


def test_installer_keeps_secure_boot_path_and_policy(installer_root):
    import yaml
    boot = yaml.safe_load((installer_root / "modules/bootloader.conf").read_text())
    assert boot["efiBootloaderId"] == "debian"     # signed GRUB has /EFI/debian built in
    users = yaml.safe_load((installer_root / "modules/users.conf").read_text())
    assert users["user"]["shell"] == "/bin/zsh"     # Calamares 3.3 key
    assert "userShell" not in users                   # 3.2 key, silently ignored by 3.3
    assert users["setRootPassword"] is False
    assert users["doAutologin"] is False
    system_minlen = int(next(line.split("=")[1] for line in
                             (REPO / "config/security/login/pwquality.conf").read_text().splitlines()
                             if line.strip().startswith("minlen")))
    assert users["passwordRequirements"]["minLength"] == system_minlen
    assert f"minlen={system_minlen}" in users["passwordRequirements"]["libpwquality"]
    pkgs = yaml.safe_load((installer_root / "modules/packages.conf").read_text())
    removed = pkgs["operations"][0]["remove"]
    assert "nexoris-installer" in removed and "live-boot" in removed


def test_installer_forbids_debian_system_account_names(installer_root):
    import yaml
    users = yaml.safe_load((installer_root / "modules/users.conf").read_text())
    forbidden = set(users["user"]["forbidden_names"])
    master = Path("/usr/share/base-passwd")
    if master.is_dir():
        system = {line.split(":")[0] for f in ("passwd.master", "group.master")
                  for line in (master / f).read_text().splitlines() if line}
    else:
        system = {"root", "operator", "sudo", "adm", "users", "nogroup", "staff"}
    assert system <= forbidden, sorted(system - forbidden)
    assert set(users["defaultGroups"]) <= forbidden     # groups the installer adds the user to


def test_installer_names_root_partition_nexoris(installer_root):
    import yaml
    part = yaml.safe_load((installer_root / "modules/partition.conf").read_text())
    root = [p for p in part["partitionLayout"] if p["mountPoint"] == "/"]
    assert len(root) == 1 and root[0]["name"] == "nexoris"
    assert root[0]["filesystem"] == "unknown"   # keep the user's file system choice


def test_installer_leaves_room_for_swap_on_minimum_disk(installer_root):
    """Calamares creates swap only if disk > requiredStorage + 2.1 GiB + swap size."""
    import yaml
    welcome = yaml.safe_load((installer_root / "modules/welcome.conf").read_text())
    minimum_disk_gib = 40e9 / 2**30                # documented 40 GB minimum
    swap_for_4gb_ram_gib = 4                        # small swap suggestion, with margin
    assert welcome["requirements"]["requiredStorage"] + 2.1 + swap_for_4gb_ram_gib < minimum_disk_gib


def test_installer_welcome_image_has_dark_background(debs, tmp_path):
    from PIL import Image
    subprocess.run(["dpkg-deb", "-x", str(debs["nexoris-installer"]), str(tmp_path)], check=True)
    img = Image.open(tmp_path / "usr/share/nexoris/installer/branding/nexoris/nexoris-welcome.png")
    img = img.convert("RGBA")
    w, h = img.size
    r, g, b, a = img.getpixel((w // 2, h // 8))  # card area above the text
    assert a == 255 and max(r, g, b) < 40      # opaque and dark on a light page


def test_installer_hides_debian_launcher(debs):
    files = contents(debs["nexoris-installer"])
    assert "/usr/share/applications/org.nexoris.Installer.desktop" in files
    preinst = subprocess.run(["dpkg-deb", "-I", str(debs["nexoris-installer"]), "preinst"],
                             capture_output=True, text=True, check=True).stdout
    postrm = subprocess.run(["dpkg-deb", "-I", str(debs["nexoris-installer"]), "postrm"],
                            capture_output=True, text=True, check=True).stdout
    for path in ("/usr/share/applications/calamares-install-debian.desktop",
                 "/etc/xdg/autostart/calamares-desktop-icon.desktop"):
        assert f"--add --rename --divert {path}.nexoris-hidden {path}" in preinst
        assert f"--remove --rename --divert {path}.nexoris-hidden {path}" in postrm


def test_branding_ships_plymouth_theme(debs, tmp_path):
    import configparser
    files = contents(debs["nexoris-branding"])
    theme = "/usr/share/plymouth/themes/nexoris"
    for name in ("nexoris.plymouth", "watermark.png", "lock.png", "entry.png", "bullet.png",
                 "throbber-0001.png", "animation-0001.png"):
        assert f"{theme}/{name}" in files, name
    subprocess.run(["dpkg-deb", "-x", str(debs["nexoris-branding"]), str(tmp_path)], check=True)
    cfg = configparser.ConfigParser()
    cfg.read(tmp_path / theme.lstrip("/") / "nexoris.plymouth")
    assert cfg["Plymouth Theme"]["ModuleName"] == "two-step"
    assert cfg["two-step"]["ImageDir"] == theme
    control = subprocess.run(["dpkg-deb", "-e", str(debs["nexoris-branding"]), str(tmp_path / "ctl")], check=True)
    assert "update-initramfs" in (tmp_path / "ctl/triggers").read_text()
    postinst = (tmp_path / "ctl/postinst").read_text()
    assert "plymouth-set-default-theme nexoris" in postinst
    assert '[ -z "$2" ]' in postinst        # first install only: keep an admin's later choice


def test_branding_depends_on_plymouth_before_selecting_theme(debs):
    """postinst runs plymouth-set-default-theme: plymouth must be configured first (dpkg orders by Depends)."""
    depends = field(debs["nexoris-branding"], "Depends")
    assert "plymouth" in [d.strip().split()[0] for d in depends.split(",")]


def test_installer_sets_up_shim_fallback_after_bootloader(installer_root, debs):
    import yaml
    settings = yaml.safe_load((installer_root / "settings.conf").read_text())
    exec_steps = next(s["exec"] for s in settings["sequence"] if "exec" in s)
    assert exec_steps.index("nexoris-efi-fallback") == exec_steps.index("bootloader") + 1
    boot = yaml.safe_load((installer_root / "modules/bootloader.conf").read_text())
    assert boot["installEFIFallback"] is False     # Calamares would copy GRUB, not shim, there
    files = contents(debs["nexoris-installer"])
    assert "/usr/lib/calamares/modules/nexoris-efi-fallback/module.desc" in files
    assert "/usr/lib/nexoris/installer/nexoris-efi-fallback" in files
    script = (REPO / "config/installer/bin/nexoris-efi-fallback").read_text()
    assert "--force-extra-removable" in script and "--uefi-secure-boot" in script and "--no-nvram" in script
    assert "force_efi_extra_removable boolean true" in script


def test_efi_fallback_matches_calamares_target_mount_paths(tmp_path):
    """The fallback script must find the target at whatever path Calamares mounts it:
    /tmp/calamares-root-XXXX (older) or /tmp/user/0/calamares-root-XXXX (current Trixie),
    and must NOT match nested mounts like .../calamares-root-XXXX/boot/efi."""
    import re
    script = (REPO / "config/installer/bin/nexoris-efi-fallback").read_text()
    m = re.search(r"grep -m1 '([^']+)'", script)
    assert m, "expected a grep pattern selecting the calamares-root mount"
    pattern = m.group(1)
    rx = re.compile(pattern)
    for path in ("/tmp/calamares-root-ab12cd34", "/tmp/user/0/calamares-root-pe4b5w3n"):
        assert rx.search(path), f"pattern {pattern!r} should match target mount {path}"
    for nested in ("/tmp/user/0/calamares-root-pe4b5w3n/boot/efi",
                   "/tmp/user/0/calamares-root-pe4b5w3n/boot"):
        assert not rx.search(nested), f"pattern {pattern!r} should not match nested mount {nested}"


def test_installer_live_session_never_locks(debs, tmp_path):
    """The live-config component writes no-lock/no-blank settings before the session starts.

    Writing them from an autostart entry was too late: kscreenlocker had already read
    its configuration and locked the live session after 5 minutes.
    """
    component = "/usr/lib/live/config/2100-nexoris-session"
    files = contents(debs["nexoris-installer"])
    assert files[component][0] == "-rwxr-xr-x"
    root = tmp_path / "pkg"
    subprocess.run(["dpkg-deb", "-x", str(debs["nexoris-installer"]), str(root)], check=True)
    script = (root / component.lstrip("/")).read_text()
    # Run it against a fake system: stub live-config's helper library and chown.
    fake = tmp_path / "fake"
    (fake / "home/nexoris").mkdir(parents=True)
    (fake / "state").mkdir()
    (tmp_path / "config.sh").write_text("component_was_executed() { [ -e \"$STATE/$1\" ]; }\n")
    (tmp_path / "bin").mkdir()
    (tmp_path / "bin/chown").write_text("#!/bin/sh\nexit 0\n")
    (tmp_path / "bin/chown").chmod(0o755)
    script = (script.replace("/usr/lib/live/config.sh", str(tmp_path / "config.sh"))
              .replace('"/home/${LIVE_USERNAME}', f'"{fake}/home/${{LIVE_USERNAME}}')
              .replace("/var/lib/live/config/", "$STATE/"))
    env = {"PATH": f"{tmp_path / 'bin'}:/usr/bin:/bin", "STATE": str(fake / "state"),
           "LIVE_CONFIG_CMDLINE": "boot=live username=nexoris"}
    subprocess.run(["sh", "-c", script], env=env, check=True, capture_output=True)
    config = fake / "home/nexoris/.config"
    assert "Autolock=false" in (config / "kscreenlockerrc").read_text()
    powerdevil = (config / "powerdevilrc").read_text()
    for profile in ("AC", "Battery", "LowBattery"):
        assert f"[{profile}][Display]\nDimDisplayWhenIdle=false\nTurnOffDisplayWhenIdle=false" in powerdevil
        assert f"[{profile}][SuspendAndShutdown]\nAutoSuspendAction=0" in powerdevil
    assert (fake / "state/nexoris-session").exists()
    # The autostart helper no longer tries to change these settings itself.
    helper = (root / "usr/bin/nexoris-installer-desktop-icon").read_text()
    assert "kwriteconfig6" not in helper


SDDM_THEME = "usr/share/sddm/themes/nexoris"


@pytest.fixture(scope="module")
def branding_root(debs, tmp_path_factory):
    root = tmp_path_factory.mktemp("branding")
    subprocess.run(["dpkg-deb", "-x", str(debs["nexoris-branding"]), str(root)], check=True)
    return root


def test_sddm_uses_nexoris_theme_without_onscreen_keyboard(branding_root, debs):
    import configparser
    conf = configparser.ConfigParser(interpolation=None)
    conf.read(branding_root / "etc/sddm.conf.d/10-nexoris.conf")
    assert conf["Theme"]["Current"] == "nexoris"
    assert conf["General"]["InputMethod"] == ""          # qtvirtualkeyboard covered the login form
    assert conf["Users"]["RememberLastUser"] == "false"
    meta = (branding_root / SDDM_THEME / "metadata.desktop").read_text()
    assert "QtVersion=6" in meta and "MainScript=Main.qml" in meta
    theme_conf = configparser.ConfigParser(interpolation=None)
    theme_conf.read(branding_root / SDDM_THEME / "theme.conf")
    background = theme_conf["General"]["background"]
    assert (branding_root / background.lstrip("/")).is_file(), background
    assert (branding_root / SDDM_THEME / "nexoris-mark.svg").is_file()
    depends = field(debs["nexoris-branding"], "Depends")
    for module in ("qml6-module-qtquick", "qml6-module-qtquick-controls", "qml6-module-qtquick-layouts"):
        assert module in depends
    assert not (branding_root / "usr/share/sddm/themes/breeze").exists()


def test_sddm_theme_renders_and_reports_failed_login(branding_root, tmp_path):
    pytest.importorskip("PySide6.QtQuick")
    out = tmp_path / "login.png"
    background = branding_root / "usr/share/wallpapers/Nexoris/contents/images/1920x1080.png"
    proc = subprocess.run(
        [sys.executable, str(REPO / "scripts/validation/render_sddm_theme.py"), str(branding_root / SDDM_THEME),
         str(out), "--fail-login", "--background", str(background)],
        capture_output=True, text=True, timeout=120, env=dict(os.environ, QT_QPA_PLATFORM="offscreen"))
    assert proc.returncode == 0, proc.stderr
    assert "TypeError" not in proc.stderr and "ReferenceError" not in proc.stderr, proc.stderr
    assert "attempts=[('analyst', 'wrong', 0)]" in proc.stdout
    assert "Login failed" in proc.stdout
    from PIL import Image
    img = Image.open(out).convert("RGB")
    assert img.size == (1280, 800)
    # The sign-in button's cyan-to-blue gradient is drawn inside the centred card.
    button = [img.getpixel((x, y)) for x in range(470, 810, 20) for y in range(500, 580, 4)]
    assert any(b > 200 and g > 150 and r < 80 for r, g, b in button)


def test_welcome_replaces_kde_welcome_center(debs):
    files = contents(debs["nexoris-control-center"])
    for path in ("/usr/bin/nexoris-welcome", "/usr/share/applications/org.nexoris.Welcome.desktop",
                 "/etc/xdg/autostart/org.nexoris.Welcome.desktop",
                 "/usr/share/icons/hicolor/scalable/apps/nexoris-welcome.svg",
                 "/usr/share/icons/hicolor/scalable/apps/nexoris-installer.svg",
                 "/usr/share/nexoris/icons/nav/dashboard.svg"):
        assert path in files, path
    conffiles = subprocess.run(["dpkg-deb", "-I", str(debs["nexoris-control-center"]), "conffiles"],
                               capture_output=True, text=True).stdout
    assert "/etc/xdg/autostart/org.nexoris.Welcome.desktop" in conffiles
    # KDE's Welcome Center is started by a kded plugin: the package diverts it away (a kded
    # configuration switch did not stop it in a live session).
    plugin = "/usr/lib/x86_64-linux-gnu/qt6/plugins/kf6/kded/kded_plasma-welcome.so"
    tmp = Path(subprocess.run(["mktemp", "-d"], capture_output=True, text=True).stdout.strip())
    subprocess.run(["dpkg-deb", "-e", str(debs["nexoris-control-center"]), str(tmp)], check=True)
    preinst, postrm = (tmp / "preinst").read_text(), (tmp / "postrm").read_text()
    assert f"--add --rename --divert {plugin}.nexoris-disabled {plugin}" in preinst
    assert f"--remove --rename --divert {plugin}.nexoris-disabled {plugin}" in postrm
    for script in (preinst, postrm):
        assert subprocess.run(["sh", "-n", "-c", script]).returncode == 0
    shutil.rmtree(tmp)
