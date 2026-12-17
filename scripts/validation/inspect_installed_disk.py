#!/usr/bin/env python3
"""Inspect a disk image after a NEXORIS OS installation, offline and read-only.

  inspect_installed_disk.py disk.qcow2 [--user NAME] [--work DIR]

The image is converted to a sparse raw file, each partition is attached to a
loop device by offset (no udev needed) and mounted read-only. Prints one
PASS/FAIL line per check and exits non-zero if any check fails. Needs root,
qemu-img, sfdisk, lsinitramfs and mtools (the ESP is read with mdir).
"""

from __future__ import annotations

import argparse
import contextlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ESP_TYPE = "C12A7328-F81F-11D2-BA4B-00A0C93EC93B"
SWAP_TYPE = "0657FD6D-A4AB-43C4-84E5-0933C84B4F4F"
LINUX_TYPES = {"0FC63DAF-8483-4772-8E79-3D69D8477DE4", "4F68BCE3-E8CD-4DB1-96E7-FBCAF984B709", "83"}


class Checks:
    def __init__(self):
        self.results: list[tuple[bool, str, str]] = []

    def check(self, ok: bool, desc: str, detail: str = "") -> bool:
        self.results.append((bool(ok), desc, detail))
        print(f"  {'PASS' if ok else 'FAIL'} {desc}" + (f" — {detail}" if detail and not ok else ""))
        return bool(ok)

    @property
    def failed(self) -> int:
        return sum(1 for ok, _, _ in self.results if not ok)


@contextlib.contextmanager
def mounted(raw: Path, start: int, size: int, mountpoint: Path):
    loop = subprocess.run(["losetup", "-f", "--show", "-r", "-o", str(start), "--sizelimit", str(size), str(raw)],
                          capture_output=True, text=True, check=True).stdout.strip()
    try:
        mountpoint.mkdir(parents=True, exist_ok=True)
        subprocess.run(["mount", "-o", "ro", loop, str(mountpoint)], check=True)
        try:
            yield mountpoint
        finally:
            subprocess.run(["umount", str(mountpoint)], check=False)
    finally:
        subprocess.run(["losetup", "-d", loop], check=False)


def dpkg_installed(root: Path) -> set[str]:
    installed, name = set(), None
    for line in (root / "var/lib/dpkg/status").read_text(errors="replace").splitlines():
        if line.startswith("Package: "):
            name = line.split(": ", 1)[1]
        elif line.startswith("Status: ") and line.endswith("install ok installed") and name:
            installed.add(name)
    return installed


def enabled(root: Path, unit: str) -> bool:
    return any(root.glob(f"etc/systemd/system/*.wants/{unit}"))


def inspect_root(root: Path, c: Checks, user: str | None) -> None:
    osr = (root / "etc/os-release").read_text() if (root / "etc/os-release").exists() else ""
    c.check("ID=nexoris" in osr, "/etc/os-release identifies NEXORIS OS")
    c.check((root / "etc/issue").read_text().startswith("NEXORIS OS"), "console banner is NEXORIS OS")
    hostname = (root / "etc/hostname").read_text().strip()
    c.check(hostname.startswith("nexoris-"), "hostname follows the installer template (nexoris-<user>)", hostname)

    passwd = [l.split(":") for l in (root / "etc/passwd").read_text().splitlines()]
    shadow = {l.split(":")[0]: l.split(":")[1] for l in (root / "etc/shadow").read_text().splitlines()}
    humans = [p for p in passwd if 1000 <= int(p[2]) < 60000]
    c.check(len(humans) == 1, "exactly one regular user account", str([p[0] for p in humans]))
    if humans:
        u = next((p for p in humans if p[0] == user), humans[0]) if user else humans[0]
        c.check(u[6] == "/bin/zsh", f"user {u[0]} has zsh as login shell", u[6])
        c.check(shadow.get(u[0], "!").startswith("$"), f"user {u[0]} has a hashed password")
        groups = {l.split(":")[0]: l.split(":")[3].split(",") for l in (root / "etc/group").read_text().splitlines()}
        c.check(u[0] in groups.get("sudo", []), f"user {u[0]} is in the sudo group (privileges via sudo)")
    c.check(shadow.get("root", "")[:1] in ("!", "*") or shadow.get("root", "") == "", "root account is locked")
    if user and user != "nexoris":
        c.check(not any(p[0] == "nexoris" for p in passwd), "live user 'nexoris' was not copied to the installed system")

    pkgs = dpkg_installed(root)
    for live_only in ("live-boot", "live-config", "nexoris-installer", "calamares-settings-debian", "calamares"):
        c.check(live_only not in pkgs, f"live-only package removed: {live_only}")
    c.check("openssh-server" not in pkgs, "no SSH server installed")
    for wanted in ("nexoris-control-center", "nexoris-branding", "nexoris-hardening", "nexoris-terminal",
                   "shim-signed", "grub-efi-amd64-signed"):
        c.check(wanted in pkgs, f"package installed: {wanted}")
    c.check("grub-efi-amd64" in pkgs or "grub-pc" in pkgs,
            "GRUB platform package installed (from the ISO pool, so kernel/GRUB updates reinstall the bootloader)")

    grub = (root / "boot/grub/grub.cfg").read_text(errors="replace") if (root / "boot/grub/grub.cfg").exists() else ""
    c.check("menuentry 'NEXORIS OS" in grub or 'menuentry "NEXORIS OS' in grub, "GRUB menu entries say NEXORIS OS")
    c.check("apparmor=1" in grub and "security=apparmor" in grub, "kernel command line enables AppArmor")
    fstab = (root / "etc/fstab").read_text()
    c.check(re.search(r"^UUID=\S+\s+/\s", fstab, re.M) is not None, "fstab mounts / by UUID")
    c.check(re.search(r"^\S+\s+\S+\s+swap\s", fstab, re.M) is not None, "fstab activates the swap partition")

    for unit in ("nftables.service", "apparmor.service", "auditd.service"):
        c.check(enabled(root, unit), f"{unit} enabled")
    dm = root / "etc/systemd/system/display-manager.service"
    # An absolute symlink: resolve it inside the mounted root, not on the host.
    dm_target = os.readlink(dm) if dm.is_symlink() else ""
    c.check(dm_target.endswith("/sddm.service") and (root / dm_target.lstrip("/")).is_file(),
            "SDDM is the enabled display manager", dm_target)
    sddm_files = [root / "etc/sddm.conf", *sorted((root / "etc/sddm.conf.d").glob("*.conf"))]
    sddm = "".join(f.read_text() for f in sddm_files if f.is_file())
    c.check(re.search(r"^\[Autologin\][^\[]*^User=\S", sddm, re.M | re.S) is None, "no automatic login configured")

    ply = (root / "etc/plymouth/plymouthd.conf").read_text() if (root / "etc/plymouth/plymouthd.conf").exists() else ""
    c.check("Theme=nexoris" in ply, "Plymouth theme is NEXORIS")
    initrds = sorted((root / "boot").glob("initrd.img-*"))
    if initrds:
        listing = subprocess.run(["lsinitramfs", str(initrds[-1])], capture_output=True, text=True).stdout
        c.check("usr/share/plymouth/themes/nexoris/nexoris.plymouth" in listing, "initramfs carries the NEXORIS splash")
    else:
        c.check(False, "initramfs present in /boot")

    sources = "".join(p.read_text(errors="replace") for p in [root / "etc/apt/sources.list",
                      *(root / "etc/apt/sources.list.d").glob("*")] if p.is_file())
    c.check("trixie-security" in sources or "debian-security" in sources, "APT security repository configured")
    c.check("/run/live/medium" not in sources, "installation medium removed from APT sources")
    c.check(not (root / "etc/fstab.orig.calamares").exists(), "no installer leftovers in /etc")


def esp_files(raw: Path, offset: int) -> set[str]:
    """List the FAT file system with mtools: no vfat kernel module or mount needed."""
    out = subprocess.run(["mdir", "-/", "-b", "-i", f"{raw}@@{offset}", "::/"], capture_output=True, text=True,
                         check=True, env={**os.environ, "MTOOLS_SKIP_CHECK": "1"}).stdout
    return {line.strip().removeprefix("::/").lower() for line in out.splitlines() if line.strip()}


def esp_sha256(raw: Path, offset: int, path: str) -> str:
    import hashlib
    data = subprocess.run(["mtype", "-i", f"{raw}@@{offset}", f"::/{path}"], capture_output=True, check=True,
                          env={**os.environ, "MTOOLS_SKIP_CHECK": "1"}).stdout
    return hashlib.sha256(data).hexdigest()


def inspect_esp(files: set[str], c: Checks) -> None:
    c.check("efi/debian/shimx64.efi" in files, "ESP: shim installed in EFI/debian (Secure Boot first stage)")
    c.check("efi/debian/grubx64.efi" in files, "ESP: signed GRUB in EFI/debian (its built-in prefix)")
    c.check("efi/boot/bootx64.efi" in files, "ESP: removable-media fallback loader present")


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("disk", type=Path)
    ap.add_argument("--user")
    ap.add_argument("--work", type=Path)
    a = ap.parse_args(argv)
    work = Path(a.work or tempfile.mkdtemp(prefix="nexoris-disk-"))
    work.mkdir(parents=True, exist_ok=True)
    raw = work / "disk.raw"
    subprocess.run(["qemu-img", "convert", "-O", "raw", str(a.disk), str(raw)], check=True)
    c = Checks()
    try:
        table = json.loads(subprocess.run(["sfdisk", "-J", str(raw)], capture_output=True, text=True,
                                          check=True).stdout)["partitiontable"]
        parts = table["partitions"]
        c.check(table["label"] == "gpt", "GPT partition table", table["label"])
        esp = next((p for p in parts if p.get("type", "").upper() == ESP_TYPE), None)
        linux = [p for p in parts if p.get("type", "").upper() in LINUX_TYPES]
        c.check(esp is not None, "EFI system partition present")
        c.check(bool(linux), "Linux root partition present")
        if linux:
            root_part = max(linux, key=lambda p: p["size"])
            c.check(root_part.get("name") == "nexoris", "root partition is named nexoris", root_part.get("name", ""))
        c.check(any(p.get("type", "").upper() == SWAP_TYPE for p in parts), "swap partition present")
        if linux:
            with mounted(raw, root_part["start"] * 512, root_part["size"] * 512, work / "root") as root:
                inspect_root(root, c, a.user)
        if esp:
            offset = esp["start"] * 512
            files = esp_files(raw, offset)
            inspect_esp(files, c)
            if {"efi/boot/bootx64.efi", "efi/debian/shimx64.efi"} <= files:
                c.check(esp_sha256(raw, offset, "EFI/boot/bootx64.efi") == esp_sha256(raw, offset, "EFI/debian/shimx64.efi"),
                        "ESP: fallback loader EFI/BOOT/BOOTX64.EFI is shim (Secure Boot without an NVRAM entry)")
                c.check("efi/boot/grubx64.efi" in files, "ESP: GRUB next to the fallback shim")
    finally:
        raw.unlink(missing_ok=True)
        if not a.work:
            shutil.rmtree(work, ignore_errors=True)
    print(f"Result: {len(c.results) - c.failed} passed, {c.failed} failed")
    return 1 if c.failed else 0


if __name__ == "__main__":
    sys.exit(main())
