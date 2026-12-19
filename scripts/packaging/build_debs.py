#!/usr/bin/env python3
"""Build the NEXORIS OS Debian packages from this repository.

Produces, in build/dist/debs/ (or --out):
  nexoris-control-center  the Control Center, privileged helper, polkit policy, tool catalog
  nexoris-branding        logo, wallpaper, KDE/Konsole/SDDM themes, os-release identity
  nexoris-hardening       nftables ruleset, sysctl, SSH, auditd, unattended-upgrades, module blacklist
  nexoris-terminal        zsh environment, banner, tmux defaults
  nexoris-installer       NEXORIS configuration, branding and launcher for the Calamares installer

Uses dpkg-deb only (no debhelper), so it also runs on non-Debian build hosts.
Output is reproducible: file mtimes are clamped to SOURCE_DATE_EPOCH (defaults to the
last git commit time) and ownership is root:root.
"""

from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
VERSION = "0.1.0"
MAINTAINER = "NEXORIS OS Project <maintainers@nexoris.invalid>"
APP = REPO / "applications/nexoris-control-center"
BRAND = REPO / "config/branding"
SEC = REPO / "config/security"
TERM = REPO / "config/system/terminal"
INSTALLER = REPO / "config/installer"
APT = REPO / "config/apt"


def source_date_epoch() -> int:
    if "SOURCE_DATE_EPOCH" in os.environ:
        return int(os.environ["SOURCE_DATE_EPOCH"])
    try:
        out = subprocess.run(["git", "-C", str(REPO), "log", "-1", "--format=%ct"], capture_output=True,
                             text=True, check=True).stdout.strip()
        return int(out)
    except (subprocess.CalledProcessError, ValueError, FileNotFoundError):
        return 1767225600  # 2026-01-01T00:00:00Z


class Package:
    def __init__(self, name: str, workdir: Path):
        self.name = name
        self.root = workdir / name
        (self.root / "DEBIAN").mkdir(parents=True)
        self.conffiles: list[str] = []

    def add(self, src: Path, dest: str, mode: int = 0o644, conffile: bool = False) -> None:
        target = self.root / dest.lstrip("/")
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(src, target)
        os.chmod(target, mode)
        if conffile:
            self.conffiles.append(dest)

    def write(self, dest: str, text: str, mode: int = 0o644, conffile: bool = False) -> None:
        target = self.root / dest.lstrip("/")
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text, encoding="utf-8")
        os.chmod(target, mode)
        if conffile:
            self.conffiles.append(dest)

    def symlink(self, dest: str, target: str) -> None:
        link = self.root / dest.lstrip("/")
        link.parent.mkdir(parents=True, exist_ok=True)
        link.symlink_to(target)

    def add_tree(self, src: Path, dest: str, pattern: str = "*") -> None:
        for path in sorted(src.rglob(pattern)):
            if path.is_file() and "__pycache__" not in path.parts:
                self.add(path, f"{dest}/{path.relative_to(src)}")

    def mkdir(self, dest: str) -> None:
        (self.root / dest.lstrip("/")).mkdir(parents=True, exist_ok=True)

    def script(self, name: str, body: str) -> None:
        path = self.root / "DEBIAN" / name
        path.write_text("#!/bin/sh\nset -e\n\n" + body.strip() + "\n\nexit 0\n")
        os.chmod(path, 0o755)

    def control(self, depends: list[str], description: str, extra: str = "") -> None:
        size_kb = sum(f.lstat().st_size for f in self.root.rglob("*") if f.is_file() and not f.is_symlink()) // 1024 + 1
        text = (
            f"Package: {self.name}\nVersion: {VERSION}\nArchitecture: all\nMaintainer: {MAINTAINER}\n"
            f"Installed-Size: {size_kb}\nSection: admin\nPriority: optional\n"
            f"Depends: {', '.join(depends)}\n{extra}"
            f"Description: {description}\n"
        )
        (self.root / "DEBIAN/control").write_text(text)
        if self.conffiles:
            (self.root / "DEBIAN/conffiles").write_text("\n".join(sorted(self.conffiles)) + "\n")

    def build(self, out: Path, epoch: int) -> Path:
        for path in [self.root, *self.root.rglob("*")]:
            if path.is_dir() and not path.is_symlink():
                os.chmod(path, 0o755)
            os.utime(path, (epoch, epoch), follow_symlinks=False)
        deb = out / f"{self.name}_{VERSION}_all.deb"
        env = dict(os.environ, SOURCE_DATE_EPOCH=str(epoch))
        subprocess.run(["dpkg-deb", "--root-owner-group", "-Zxz", "--build", str(self.root), str(deb)],
                       check=True, env=env, stdout=subprocess.DEVNULL)
        return deb


# ---------------------------------------------------------------------------
KDED_WELCOME = "/usr/lib/x86_64-linux-gnu/qt6/plugins/kf6/kded/kded_plasma-welcome.so"


def build_control_center(work: Path) -> Package:
    p = Package("nexoris-control-center", work)
    p.add_tree(APP / "nexoris_cc", "/usr/lib/python3/dist-packages/nexoris_cc", "*.py")
    p.write("/usr/bin/nexoris-control-center",
            "#!/usr/bin/python3\nimport sys\nfrom nexoris_cc.app import main\nsys.exit(main())\n", 0o755)
    p.write("/usr/bin/nexoris-scope",
            "#!/usr/bin/python3\nimport sys\nfrom nexoris_cc.scope_cli import main\nsys.exit(main())\n", 0o755)
    p.write("/usr/bin/nexoris-release",
            "#!/usr/bin/python3\nimport sys\nfrom nexoris_cc.release import main\nsys.exit(main())\n", 0o755)
    p.write("/usr/bin/nexoris-lab",
            "#!/usr/bin/python3\nimport sys\nfrom nexoris_cc.lab_cli import main\nsys.exit(main())\n", 0o755)
    # Metasploitable 2 VM launcher (standalone script; shipped under /usr/share and wrapped).
    p.add(REPO / "scripts/lab/metasploitable.py", "/usr/share/nexoris/lab-vm/metasploitable.py", 0o755)
    p.write("/usr/bin/nexoris-lab-vm",
            "#!/usr/bin/python3\nimport runpy, sys\n"
            "sys.argv[0] = 'nexoris-lab-vm'\n"
            "runpy.run_path('/usr/share/nexoris/lab-vm/metasploitable.py', run_name='__main__')\n", 0o755)
    # Isolated-lab definitions and container build contexts (root-owned, read at runtime).
    p.add_tree(REPO / "containers/lab", "/usr/share/nexoris/lab")
    p.add(APP / "helper/nexoris-helper", "/usr/libexec/nexoris/nexoris-helper", 0o755)
    p.add(APP / "data/org.nexoris.helper.policy", "/usr/share/polkit-1/actions/org.nexoris.helper.policy")
    p.add(APP / "data/org.nexoris.ControlCenter.desktop", "/usr/share/applications/org.nexoris.ControlCenter.desktop")
    p.write("/usr/bin/nexoris-welcome",
            "#!/usr/bin/python3\nimport sys\nfrom nexoris_cc.welcome import main\nsys.exit(main())\n", 0o755)
    p.add(APP / "data/org.nexoris.Welcome.desktop", "/usr/share/applications/org.nexoris.Welcome.desktop")
    p.add(APP / "data/nexoris-welcome-autostart.desktop", "/etc/xdg/autostart/org.nexoris.Welcome.desktop",
          conffile=True)
    for icon in sorted((BRAND / "icons/apps").glob("*.svg")):
        p.add(icon, f"/usr/share/icons/hicolor/scalable/apps/{icon.name}")
    for icon in sorted((BRAND / "icons/nav").glob("*.svg")):
        p.add(icon, f"/usr/share/nexoris/icons/nav/{icon.name}")
    for f in sorted((REPO / "tools/catalog").glob("*.yaml")):
        p.add(f, f"/usr/share/nexoris/catalog/{f.name}")
    # MITRE ATT&CK knowledge base (generated by scripts/data/build_attack_kb.py) and its notice.
    for f in sorted((APP / "data/attack").iterdir()):
        p.add(f, f"/usr/share/nexoris/data/attack/{f.name}")
    p.script("postinst", """
if [ "$1" = configure ] && command -v gtk-update-icon-cache >/dev/null 2>&1; then
    gtk-update-icon-cache -q /usr/share/icons/hicolor || true
fi
""")
    # NEXORIS Welcome replaces KDE's Welcome Center (plasma-welcome, a dependency of
    # plasma-desktop), which its kded plugin opens at first login and after Plasma
    # updates. Diverting the plugin file keeps kded from loading it; the Welcome
    # Center application itself stays available in the menu.
    p.script("preinst", f"""
if [ "$1" = install ] || [ "$1" = upgrade ]; then
    dpkg-divert --package nexoris-control-center --add --rename --divert {KDED_WELCOME}.nexoris-disabled {KDED_WELCOME}
fi
""")
    p.script("postrm", f"""
if [ "$1" = remove ] || [ "$1" = abort-install ] || [ "$1" = disappear ]; then
    dpkg-divert --package nexoris-control-center --remove --rename --divert {KDED_WELCOME}.nexoris-disabled {KDED_WELCOME}
fi
""")
    p.control(
        ["python3 (>= 3.11)", "python3-pyside6.qtcore", "python3-pyside6.qtgui", "python3-pyside6.qtwidgets",
         "python3-psutil", "python3-yaml", "python3-jsonschema", "python3-defusedxml", "python3-dnspython",
         "qt6-svg-plugins", "fonts-dejavu-core", "pkexec", "polkitd", "minisign"],
        "NEXORIS Control Center\n"
        " Desktop control plane of NEXORIS OS: live system dashboard, security tool\n"
        " manager, and Pentest / Red Team / DFIR / OSINT workspaces with enforced scope.\n"
        " Privileged operations go through a polkit-authorised helper that only\n"
        " installs packages listed in the root-owned tool catalog.",
        extra="Recommends: pipx, git, podman, nmap, sleuthkit\n"
              "Suggests: qemu-system-x86, docker.io\n",
    )
    return p


def render_png(svg: Path, png: Path, width: int, height: int) -> None:
    """Rasterise an SVG with Qt (build dependency: python3-pyside6.qtsvg)."""
    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    from PySide6.QtCore import QRectF, Qt
    from PySide6.QtGui import QGuiApplication, QImage, QPainter
    from PySide6.QtSvg import QSvgRenderer

    _app = QGuiApplication.instance() or QGuiApplication([])
    renderer = QSvgRenderer(str(svg))
    if not renderer.isValid():
        raise SystemExit(f"invalid SVG: {svg}")
    # ARGB and an explicit fill: QImage memory is uninitialised, and transparent
    # artwork (logos) would otherwise show garbage.
    image = QImage(width, height, QImage.Format_ARGB32_Premultiplied)
    image.fill(Qt.transparent)
    painter = QPainter(image)
    painter.setRenderHint(QPainter.Antialiasing)
    painter.setRenderHint(QPainter.SmoothPixmapTransform)
    renderer.render(painter, QRectF(0, 0, width, height))
    painter.end()
    png.parent.mkdir(parents=True, exist_ok=True)
    if not image.save(str(png), "PNG"):
        raise SystemExit(f"could not write {png}")


LNF = "/usr/share/plasma/look-and-feel/org.nexoris.desktop"


def build_branding(work: Path) -> Package:
    p = Package("nexoris-branding", work)
    wall = "/usr/share/wallpapers/Nexoris"
    with tempfile.TemporaryDirectory() as tmp:
        for w, h in ((3840, 2160), (2560, 1440), (1920, 1080), (1366, 768)):
            png = Path(tmp) / f"{w}x{h}.png"
            render_png(BRAND / "wallpaper/nexoris-wallpaper.svg", png, w, h)
            p.add(png, f"{wall}/contents/images/{w}x{h}.png")
        preview = Path(tmp) / "preview.png"
        render_png(BRAND / "wallpaper/nexoris-wallpaper.svg", preview, 640, 360)
        p.add(preview, f"{LNF}/contents/previews/preview.png")
        # Plymouth boot splash (two-step): watermark logo + procedural spinner and prompt assets.
        ply = "/usr/share/plymouth/themes/nexoris"
        watermark = Path(tmp) / "watermark.png"
        render_png(BRAND / "logo/nexoris-wordmark.svg", watermark, 410, 110)
        p.add(watermark, f"{ply}/watermark.png")
        sys.path.insert(0, str(Path(__file__).resolve().parent))
        import plymouth_art
        for img in plymouth_art.write_theme_images(Path(tmp) / "plymouth"):
            p.add(img, f"{ply}/{img.name}")
        p.add(BRAND / "plymouth/nexoris.plymouth", f"{ply}/nexoris.plymouth")
        # initramfs-tools hook: copy the NEXORIS theme (and the two-step/label
        # plugins it needs) into every initramfs, and make it the default inside
        # the image. The stock plymouth hook only copies whichever theme is
        # default when update-initramfs runs; under live-build's deferred
        # trigger ordering that is not reliably ours, so we include it directly.
        p.write("/usr/share/initramfs-tools/hooks/nexoris-plymouth", """#!/bin/sh
PREREQ=""
prereqs() { echo "$PREREQ"; }
case "$1" in prereqs) prereqs; exit 0;; esac
. /usr/share/initramfs-tools/hook-functions
theme=/usr/share/plymouth/themes/nexoris
[ -d "$theme" ] || exit 0
mkdir -p "$DESTDIR$theme"
cp -a "$theme/." "$DESTDIR$theme/"
for plugin in two-step label; do
    for so in /usr/lib/*/plymouth/$plugin.so; do
        [ -e "$so" ] && copy_file plugin "$so"
    done
done
# Make NEXORIS the active theme inside the initramfs regardless of the host default.
mkdir -p "$DESTDIR/usr/share/plymouth/themes"
ln -sf nexoris/nexoris.plymouth "$DESTDIR/usr/share/plymouth/themes/default.plymouth"
exit 0
""", 0o755)
        grub = Path(tmp) / "grub.png"
        render_png(BRAND / "wallpaper/nexoris-wallpaper.svg", grub, 1920, 1080)
        p.add(grub, "/usr/share/nexoris/branding/grub-background.png")
    p.write(f"{wall}/metadata.json",
            '{\n  "KPlugin": {\n    "Id": "Nexoris",\n    "Name": "NEXORIS Lattice",\n'
            '    "License": "CC-BY-SA-4.0",\n    "Authors": [{"Name": "NEXORIS OS Project"}]\n  }\n}\n')
    # Global theme (look-and-feel package): NEXORIS defaults and first-login layout.
    # A real copy, not a symlink: KPackage ignores files that resolve outside the package.
    p.add(BRAND / "kde/look-and-feel/metadata.json", f"{LNF}/metadata.json")
    p.add(BRAND / "kde/look-and-feel/defaults", f"{LNF}/contents/defaults")
    p.add(BRAND / "kde/look-and-feel/layouts/org.kde.plasma.desktop-layout.js",
          f"{LNF}/contents/layouts/org.kde.plasma.desktop-layout.js")
    p.add(BRAND / "logo/nexoris-mark.svg", "/usr/share/nexoris/branding/nexoris-mark.svg")
    p.add(BRAND / "logo/nexoris-wordmark.svg", "/usr/share/nexoris/branding/nexoris-wordmark.svg")
    p.add(BRAND / "logo/nexoris-mark.svg", "/usr/share/icons/hicolor/scalable/apps/nexoris.svg")
    p.add(BRAND / "kde/Nexoris.colors", "/usr/share/color-schemes/Nexoris.colors")
    p.add(BRAND / "kde/kdeglobals", "/etc/xdg/kdeglobals", conffile=True)
    p.add(BRAND / "konsole/Nexoris.colorscheme", "/usr/share/konsole/Nexoris.colorscheme")
    p.add(BRAND / "konsole/Nexoris.profile", "/usr/share/konsole/Nexoris.profile")
    p.add(BRAND / "konsole/konsolerc", "/etc/xdg/konsolerc", conffile=True)
    p.add(BRAND / "sddm/nexoris.conf", "/etc/sddm.conf.d/10-nexoris.conf", conffile=True)
    # Login screen: the NEXORIS SDDM theme (original QML, Qt 6).
    for f in sorted((BRAND / "sddm/theme").iterdir()):
        p.add(f, f"/usr/share/sddm/themes/nexoris/{f.name}")
    p.add(BRAND / "logo/nexoris-mark.svg", "/usr/share/sddm/themes/nexoris/nexoris-mark.svg")
    p.add(BRAND / "grub/nexoris.cfg", "/etc/default/grub.d/50-nexoris.cfg", conffile=True)
    p.add(REPO / "config/system/os/os-release", "/usr/lib/os-release")
    # /usr/lib/os-release belongs to base-files: divert Debian's copy before unpacking ours.
    p.script("preinst", """
if [ "$1" = install ] || [ "$1" = upgrade ]; then
    dpkg-divert --package nexoris-branding --add --rename \\
        --divert /usr/lib/os-release.debian /usr/lib/os-release
fi
""")
    p.script("postrm", """
if [ "$1" = remove ] || [ "$1" = abort-install ] || [ "$1" = disappear ]; then
    dpkg-divert --package nexoris-branding --remove --rename \\
        --divert /usr/lib/os-release.debian /usr/lib/os-release
fi
""")
    p.script("postinst", """
if [ "$1" = configure ] && command -v gtk-update-icon-cache >/dev/null 2>&1; then
    gtk-update-icon-cache -q /usr/share/icons/hicolor || true
fi
# Boot splash: select the NEXORIS theme on first installation only, so a theme
# the administrator chose later survives upgrades. The initramfs is rebuilt by
# the update-initramfs trigger (DEBIAN/triggers).
if [ "$1" = configure ] && [ -z "$2" ] && command -v plymouth-set-default-theme >/dev/null 2>&1; then
    plymouth-set-default-theme nexoris || true
fi
""")
    p.script("prerm", """
if [ "$1" = remove ] && command -v plymouth-set-default-theme >/dev/null 2>&1; then
    if [ "$(plymouth-set-default-theme 2>/dev/null)" = nexoris ]; then
        plymouth-set-default-theme --reset || true
    fi
fi
""")
    p.write("/DEBIAN/triggers", "activate-noawait update-initramfs\n")
    # plymouth is a dependency so it is configured (its plymouthd.conf conffile
    # installed) before our postinst selects the theme.
    p.control(["base-files", "dpkg (>= 1.19)", "plymouth", "plymouth-themes",
               # QML modules the SDDM theme imports.
               "qml6-module-qtquick", "qml6-module-qtquick-controls", "qml6-module-qtquick-layouts"],
              "NEXORIS OS visual identity\n"
              " Logo, wallpaper, KDE colour scheme, Konsole profile, SDDM and GRUB artwork,\n"
              " and the os-release identity (ID=nexoris, ID_LIKE=debian).",
              extra="Recommends: fonts-inter, fonts-jetbrains-mono, plasma-workspace, plymouth-label\n")
    return p


def build_hardening(work: Path) -> Package:
    p = Package("nexoris-hardening", work)
    p.add(SEC / "nftables/nexoris.nft", "/etc/nexoris/nftables.nft", conffile=True)
    p.mkdir("/etc/nexoris/nftables.d")
    p.add(SEC / "systemd/nftables-nexoris.conf", "/usr/lib/systemd/system/nftables.service.d/50-nexoris.conf")
    p.add(SEC / "sysctl/90-nexoris-hardening.conf", "/usr/lib/sysctl.d/90-nexoris-hardening.conf")
    p.add(SEC / "ssh/50-nexoris.conf", "/etc/ssh/sshd_config.d/50-nexoris.conf", conffile=True)
    p.add(SEC / "audit/50-nexoris.rules", "/etc/audit/rules.d/50-nexoris.rules", conffile=True)
    p.add(SEC / "apt/50nexoris-unattended-upgrades", "/etc/apt/apt.conf.d/50nexoris-unattended-upgrades", conffile=True)
    p.add(SEC / "apt/20nexoris-auto-upgrades", "/etc/apt/apt.conf.d/20nexoris-auto-upgrades", conffile=True)
    p.add(SEC / "apt/15nexoris-update-stamp", "/etc/apt/apt.conf.d/15nexoris-update-stamp", conffile=True)
    p.add(SEC / "modprobe/nexoris-blacklist.conf", "/etc/modprobe.d/nexoris-blacklist.conf", conffile=True)
    p.add(SEC / "login/pwquality.conf", "/etc/security/pwquality.conf.d/50-nexoris.conf", conffile=True)
    # AppArmor profile for the privileged helper (complain mode; see KNOWN-ISSUES K9/H1).
    p.add(SEC / "apparmor/usr.libexec.nexoris.nexoris-helper",
          "/etc/apparmor.d/usr.libexec.nexoris.nexoris-helper", conffile=True)
    # AIDE integrity rules, first-boot database init service, and Lynis profile.
    p.add(SEC / "aide/50-nexoris.conf", "/etc/aide/aide.conf.d/50-nexoris.conf", conffile=True)
    p.add(SEC / "aide/nexoris-aide-init.service", "/usr/lib/systemd/system/nexoris-aide-init.service")
    p.add(SEC / "lynis/custom.prf", "/etc/lynis/custom.prf", conffile=True)
    # NEXORIS archive signing key (public half) + deb822 source. The source
    # ships disabled (Enabled: no) until the archive is publicly hosted; the
    # keyring shipped here is a DEVELOPMENT key, replaced at release. apt
    # verifies the repo against this keyring only (Signed-By), never apt-key.
    p.add(APT / "nexoris-archive-keyring.gpg", "/usr/share/keyrings/nexoris-archive-keyring.gpg")
    p.add(APT / "nexoris.sources", "/etc/apt/sources.list.d/nexoris.sources", conffile=True)
    p.script("postinst", """
if [ "$1" = configure ]; then
    if command -v deb-systemd-helper >/dev/null 2>&1; then
        deb-systemd-helper enable nftables.service >/dev/null || true
        deb-systemd-helper enable auditd.service >/dev/null || true
        deb-systemd-helper enable apparmor.service >/dev/null || true
        deb-systemd-helper enable nexoris-aide-init.service >/dev/null || true
    fi
    # Load the helper AppArmor profile if AppArmor is running (no-op in a chroot/live build).
    if command -v apparmor_parser >/dev/null 2>&1 && [ -d /sys/kernel/security/apparmor ]; then
        apparmor_parser -r -W /etc/apparmor.d/usr.libexec.nexoris.nexoris-helper 2>/dev/null || true
    fi
    if [ -d /run/systemd/system ]; then
        systemctl daemon-reload || true
        systemctl restart nftables.service || true
        sysctl --system >/dev/null 2>&1 || true
    fi
fi
""")
    p.control(["nftables", "apparmor", "auditd", "unattended-upgrades", "libpam-pwquality", "init-system-helpers"],
              "NEXORIS OS security baseline\n"
              " Default-deny nftables firewall, kernel sysctl hardening, auditd rules,\n"
              " hardened (but not installed) SSH server settings, automatic security\n"
              " updates and a blacklist of rarely used network protocols.",
              # Note: apt-listbugs is deliberately NOT recommended. It installs an APT
              # hook that queries the Debian bug tracker over the network on every apt
              # run — unwanted phone-home on a security distro, and it breaks offline/
              # sandboxed apt (including the ISO build). debsums/needrestart/libpam-tmpdir/
              # apt-listchanges are local-only.
              extra="Recommends: apparmor-profiles, apparmor-profiles-extra, needrestart, debsums,\n"
                    " libpam-tmpdir, apt-listchanges, aide, aide-common, lynis\n")
    return p


def build_terminal(work: Path) -> Package:
    p = Package("nexoris-terminal", work)
    p.add(TERM / "nexoris.zsh", "/usr/share/nexoris/zsh/nexoris.zsh")
    p.add(TERM / "nexoris-banner", "/usr/bin/nexoris-banner", 0o755)
    p.add(TERM / "zshrc.skel", "/etc/skel/.zshrc", conffile=True)
    p.add(TERM / "tmux.conf", "/etc/skel/.tmux.conf", conffile=True)
    p.script("postinst", """
if [ "$1" = configure ]; then
    # New accounts get zsh. Existing accounts are left alone.
    if [ -f /etc/adduser.conf ]; then
        sed -i -E 's|^#?[[:space:]]*DSHELL=.*|DSHELL=/bin/zsh|' /etc/adduser.conf
    fi
    if [ -f /etc/default/useradd ]; then
        if grep -qE '^#?[[:space:]]*SHELL=' /etc/default/useradd; then
            sed -i -E 's|^#?[[:space:]]*SHELL=.*|SHELL=/bin/zsh|' /etc/default/useradd
        else
            echo 'SHELL=/bin/zsh' >> /etc/default/useradd
        fi
    fi
fi
""")
    p.control(["zsh", "zsh-autosuggestions", "zsh-syntax-highlighting", "tmux", "fzf", "iproute2", "procps",
               "bsdutils"],
              "NEXORIS OS terminal environment\n"
              " Zsh configuration with a NEXORIS prompt, history management, security\n"
              " aliases, session recording, a system banner and tmux defaults.",
              extra="Recommends: bat, ripgrep, jq, fastfetch\n")
    return p


# Debian launcher files hidden while nexoris-installer is installed (live media only).
INSTALLER_DIVERSIONS = (
    "/usr/share/applications/calamares-install-debian.desktop",
    "/etc/xdg/autostart/calamares-desktop-icon.desktop",
)


def build_installer(work: Path) -> Package:
    p = Package("nexoris-installer", work)
    cfg = "/usr/share/nexoris/installer"
    p.add(INSTALLER / "settings.conf", f"{cfg}/settings.conf")
    for conf in sorted((INSTALLER / "modules").glob("*.conf")):
        p.add(conf, f"{cfg}/modules/{conf.name}")
    brand = INSTALLER / "branding/nexoris"
    for name in ("branding.desc", "show.qml", "stylesheet.qss"):
        p.add(brand / name, f"{cfg}/branding/nexoris/{name}")
    with tempfile.TemporaryDirectory() as tmp:
        for svg, png, w, h in ((BRAND / "logo/nexoris-mark.svg", "nexoris-logo.png", 256, 256),
                               (brand / "welcome.svg", "nexoris-welcome.png", 860, 260),
                               (BRAND / "wallpaper/nexoris-wallpaper.svg", "slide-lattice.png", 640, 360)):
            out = Path(tmp) / png
            render_png(svg, out, w, h)
            p.add(out, f"{cfg}/branding/nexoris/{png}")
    # With -c, Calamares also expects its QML directory inside the config directory.
    p.symlink(f"{cfg}/qml", "/usr/share/calamares/qml")
    p.add(INSTALLER / "bin/nexoris-install", "/usr/bin/nexoris-install", 0o755)
    p.add(INSTALLER / "bin/nexoris-installer-desktop-icon", "/usr/bin/nexoris-installer-desktop-icon", 0o755)
    # Extra installer jobs, found through modules-search (/usr/lib/calamares/modules).
    for desc in sorted((INSTALLER / "modules-local").glob("*/module.desc")):
        p.add(desc, f"/usr/lib/calamares/modules/{desc.parent.name}/module.desc")
    # live-config component: keeps the live session's screen on and unlocked during installs.
    p.add(INSTALLER / "live-config/2100-nexoris-session", "/usr/lib/live/config/2100-nexoris-session", 0o755)
    p.add(INSTALLER / "bin/nexoris-efi-fallback", "/usr/lib/nexoris/installer/nexoris-efi-fallback", 0o755)
    p.add(INSTALLER / "desktop/org.nexoris.Installer.desktop", "/usr/share/applications/org.nexoris.Installer.desktop")
    p.add(INSTALLER / "desktop/nexoris-installer-icon.desktop", "/etc/xdg/autostart/nexoris-installer-icon.desktop",
          conffile=True)
    p.add(INSTALLER / "README.md", "/usr/share/doc/nexoris-installer/README.md")
    adds = "\n".join(f"    dpkg-divert --package nexoris-installer --add --rename --divert {f}.nexoris-hidden {f}"
                     for f in INSTALLER_DIVERSIONS)
    removes = "\n".join(f"    dpkg-divert --package nexoris-installer --remove --rename --divert {f}.nexoris-hidden {f}"
                        for f in INSTALLER_DIVERSIONS)
    # Hide Debian's "Install Debian" launcher and desktop icon; ours replace them.
    p.script("preinst", f"""
if [ "$1" = install ] || [ "$1" = upgrade ]; then
{adds}
fi
""")
    p.script("postrm", f"""
if [ "$1" = remove ] || [ "$1" = abort-install ] || [ "$1" = disappear ]; then
{removes}
fi
""")
    p.control(["calamares (>= 3.3)", "calamares-settings-debian", "pkexec", "sudo", "x11-xserver-utils",
               "xdg-user-dirs", "dpkg (>= 1.19)"],
              "NEXORIS OS installer configuration\n"
              " Calamares settings, NEXORIS branding and the \"Install NEXORIS OS\" launcher\n"
              " for the live system. Removed from the installed system by the installer.")
    return p


BUILDERS = {
    "nexoris-control-center": build_control_center,
    "nexoris-branding": build_branding,
    "nexoris-hardening": build_hardening,
    "nexoris-terminal": build_terminal,
    "nexoris-installer": build_installer,
}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--out", type=Path, default=REPO / "build/dist/debs")
    ap.add_argument("packages", nargs="*", help=f"subset of: {', '.join(BUILDERS)} (default: all)")
    args = ap.parse_args()
    unknown = set(args.packages) - set(BUILDERS)
    if unknown:
        ap.error(f"unknown package(s): {', '.join(sorted(unknown))}")
    if shutil.which("dpkg-deb") is None:
        print("dpkg-deb is required", file=sys.stderr)
        return 1
    args.out.mkdir(parents=True, exist_ok=True)
    epoch = source_date_epoch()
    with tempfile.TemporaryDirectory(prefix="nexoris-debs-") as tmp:
        for name in args.packages or BUILDERS:
            pkg = BUILDERS[name](Path(tmp))
            deb = pkg.build(args.out, epoch)
            print(f"built {deb.relative_to(REPO) if deb.is_relative_to(REPO) else deb}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
