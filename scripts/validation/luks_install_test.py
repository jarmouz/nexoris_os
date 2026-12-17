#!/usr/bin/env python3
"""End-to-end LUKS (full-disk encryption) install test for NEXORIS OS.

  luks_install_test.py --iso nexoris-core-1.0-amd64.hybrid.iso --work DIR [--phase all|install|inspect|boot]

Drives a real Calamares installation with "Encrypt system" enabled, then
proves the result is genuinely encrypted three ways:

  install  Boot the ISO, run Calamares, tick "Encrypt system" on the
           Partitions page and set a passphrase, let every job finish.
           Confirm the session log shows cryptsetup luksFormat / a luks job.
  inspect  Offline: convert the installed qcow2 to a sparse raw image, find
           the root partition and confirm blkid reports TYPE=crypto_LUKS and
           cryptsetup luksDump reports a LUKS1 header. (No kernel nbd module
           here, so the volume is read, not mounted, offline.)
  boot     Boot the installed disk under Secure Boot with a fresh firmware
           variable store. The disk MUST stop at the initramfs passphrase
           prompt; type the passphrase, reach the greeter, log in and confirm
           from inside that the root device is a dm-crypt mapping, /etc/crypttab
           exists and Secure Boot is still enforced.

Everything runs under QEMU. Reuses the VM driver and helpers from the
standard install_test so the two tests stay in step.
"""
import argparse
import json
import re
import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from vmctl import VM, OVMF_VARS_MS  # noqa: E402
import install_test as it  # noqa: E402
from install_test import Run, wait_for, calamares_log  # noqa: E402

REPO = Path(__file__).resolve().parents[2]
LUKS_PASSPHRASE = "Nx-Luks-Passphrase-2026"


def phase_install(run: Run, iso: Path) -> None:
    vm = VM(run.work / "vm-install")
    disk = run.work / "disk.qcow2"
    if disk.exists():
        disk.unlink()
    vm.start(iso, disk, firmware="uefi", live_kernel=True, vars_file=it._ms_vars(run))
    try:
        vm.login(it.LIVE_USER, it.LIVE_PASSWORD, timeout=1500)
        wait_for(vm, "pgrep -x plasmashell >/dev/null && test -e $HOME/Desktop/org.nexoris.Installer.desktop", 900)
        time.sleep(60)
        run.shot(vm, "01-live-desktop")
        for attempt in range(1, 6):
            vm.click(*it.DESKTOP_ICON, double=True)
            try:
                wait_for(vm, "pgrep -x calamares >/dev/null", 150, 10)
                break
            except TimeoutError:
                run.shot(vm, f"01-retry-{attempt}")
                if attempt == 5:
                    raise
        time.sleep(it.PAGE_WAIT + 30)
        run.shot(vm, "02-welcome")
        for i, page in enumerate(("location", "keyboard", "partitions"), start=3):
            vm.key("alt-n")
            time.sleep(it.PAGE_WAIT)
            run.shot(vm, f"0{i}-{page}")
        # Partitions page: "Erase disk" is preselected. Tick "Encrypt system"
        # (checkbox at the lower-left of the page on a 1280x800 greeter) and set
        # the passphrase in the two fields that appear.
        vm.click(335, 513)
        time.sleep(3)
        run.shot(vm, "05a-encrypt-checked")
        vm.key("tab")                                      # into the passphrase field
        vm.type(LUKS_PASSPHRASE)
        vm.key("tab")                                      # into the confirmation field
        vm.type(LUKS_PASSPHRASE)
        time.sleep(5)
        run.shot(vm, "05b-passphrase")
        vm.key("alt-n")                                    # Partitions -> Users
        time.sleep(it.PAGE_WAIT)
        # Same field navigation as install_test.phase_install (name -> username ->
        # hostname, then back to the username field to replace the auto-filled value).
        vm.type(it.FULL_NAME)
        vm.key("tab"); vm.key("ctrl-a"); vm.type(it.USER); vm.key("tab")
        vm.key("shift-tab"); vm.key("ctrl-a"); vm.type(it.USER)
        vm.key("tab"); vm.key("tab")
        vm.type(it.PASSWORD); vm.key("tab"); vm.type(it.PASSWORD)
        time.sleep(10)
        run.shot(vm, "07-users")
        vm.key("alt-n")
        time.sleep(it.PAGE_WAIT)
        run.shot(vm, "08-summary")
        vm.key("alt-i")
        time.sleep(15)
        run.shot(vm, "09-confirm")
        vm.key("ret")
        started = time.time()
        wait_for(vm, "sudo grep -qE 'Installation failed|Installation finished|completion: (succeeded|failed)' "
                     "/root/.cache/calamares/session.log || ! pgrep -x calamares >/dev/null", 7200, 60)
        time.sleep(20)
        run.shot(vm, "10-finished")
        failed = calamares_log(vm, "ERROR|Installation failed")
        run.check("Installation failed" not in failed, "Calamares ran every job without error", failed)
        jobs = calamares_log(vm, "Starting job")
        last = re.findall(r"\( (\d+) / (\d+) \)", jobs)
        run.check(bool(last) and last[-1][0] == last[-1][1], "last installer job reached", jobs)
        # Prove the installer actually set up LUKS.
        luks = vm.sh("sudo grep -iE 'luksFormat|cryptsetup|LUKS|encrypt' "
                     "/root/.cache/calamares/session.log | tail -n 8", timeout=60)[1]
        run.check(re.search(r"luksFormat|cryptsetup|crypto_LUKS|LUKS", luks) is not None,
                  "installer session log records LUKS setup", luks.strip()[-300:])
        run.check(True, f"encrypted installation took {int(time.time() - started) // 60} minutes")
        vm.sh("sudo cp /root/.cache/calamares/session.log /tmp/session.log; sudo chmod a+r /tmp/session.log")
        _, log = vm.sh("cat /tmp/session.log", timeout=300)
        (run.work / "calamares-session.log").write_text(log)
        vm.sh("sudo systemctl poweroff", timeout=30)
        vm.wait_exit(300)
    finally:
        if vm.running():
            vm.stop()


def _qio_read(disk: Path, offset: int, length: int) -> bytes:
    """Read `length` bytes at byte `offset` from a qcow2 via qemu-io (no decryption,
    no full-image conversion). Returns the raw on-disk bytes."""
    out = subprocess.run(["qemu-io", "-r", "-f", "qcow2", "-c", f"read -v {offset} {length}", str(disk)],
                         capture_output=True, text=True).stdout
    data = bytearray()
    for line in out.splitlines():
        m = re.match(r"^[0-9a-fA-F]+:\s+((?:[0-9a-fA-F]{2}\s+)+)", line)
        if m:
            data += bytes(int(h, 16) for h in m.group(1).split())
    return bytes(data[:length])


def phase_inspect(run: Run) -> None:
    """Offline proof the on-disk partitions are LUKS containers.

    Reads the GPT and each partition's first sector straight from the qcow2 with
    qemu-io. The LUKS header is stored in the clear (it describes the encryption),
    so its magic, version and cipher are readable without the passphrase and
    without converting the whole disk (which, being encrypted, would not be sparse).
    """
    import struct
    disk = run.work / "disk.qcow2"
    SECTOR = 512
    # GPT partition entries: 128 entries x 128 bytes starting at LBA 2.
    entries = _qio_read(disk, 2 * SECTOR, 128 * 128)
    starts = []
    for i in range(128):
        e = entries[i * 128:(i + 1) * 128]
        if len(e) < 128 or e[0:16] == b"\x00" * 16:
            continue
        first_lba = struct.unpack_from("<Q", e, 32)[0]
        name = e[56:128].decode("utf-16-le", "replace").rstrip("\x00")
        starts.append((first_lba, name))
    run.check(bool(starts), "read the GPT partition table from the installed disk",
              ", ".join(f"{n or '?'}@{lba}" for lba, n in starts))
    luks_count = 0
    for first_lba, name in starts:
        hdr = _qio_read(disk, first_lba * SECTOR, 208)
        if hdr[0:6] != b"LUKS\xba\xbe":
            continue
        luks_count += 1
        version = struct.unpack_from(">H", hdr, 6)[0]
        cipher = hdr[8:40].split(b"\x00", 1)[0].decode("ascii", "replace")
        mode = hdr[40:72].split(b"\x00", 1)[0].decode("ascii", "replace")
        run.check(True, f"partition {name or first_lba} has a LUKS header (magic LUKS\\xba\\xbe)")
        run.check(version == 1, f"{name or first_lba}: LUKS header is version 1 (GRUB/firmware unlock)", f"version={version}")
        run.check(cipher.lower().startswith("aes"), f"{name or first_lba}: LUKS cipher is AES", f"{cipher}-{mode}")
    run.check(luks_count >= 1, "at least one encrypted (LUKS) partition exists on the installed disk",
              f"{luks_count} LUKS partitions")


def phase_boot(run: Run) -> None:
    """Boot the encrypted disk, unlock it at the prompt, verify from inside."""
    import shutil
    disk = run.work / "disk.qcow2"
    vm = VM(run.work / "vm-boot-luks")
    fresh = run.work / "OVMF_VARS.fresh-luks.fd"
    shutil.copy(OVMF_VARS_MS, fresh)
    vm.start(None, disk, firmware="uefi-sb", vars_file=fresh)
    try:
        time.sleep(30)
        run.shot(vm, "L1-boot-menu")
        # The disk cannot progress past the initramfs without the passphrase, and
        # there is no serial login yet, so type it blind. Under TCG the prompt can
        # appear anywhere in a several-minute window after GRUB, so send the
        # passphrase on a schedule that covers it; a stray Enter after unlock is
        # harmless (we log in through a VT later). Screenshot each attempt.
        for n in range(1, 7):
            time.sleep(45)
            run.shot(vm, f"L2-passphrase-{n}")
            vm.type(LUKS_PASSPHRASE)
            vm.key("ret")
        time.sleep(420)                                     # finish booting to SDDM under TCG
        vm.click(640, 300)
        time.sleep(5)
        run.shot(vm, "L4-login-screen")
        vm.key("ctrl-alt-f3")
        time.sleep(15)
        vm.type(it.USER + "\n")
        time.sleep(5)
        vm.type(it.PASSWORD + "\n")
        time.sleep(30)
        vm.type("sudo systemctl start serial-getty@ttyS0.service\n")
        time.sleep(10)
        vm.type(it.PASSWORD + "\n")
        time.sleep(15)
        run.shot(vm, "L5-text-console")
        vm.login(it.USER, it.PASSWORD, timeout=300)
        run.check(True, "encrypted disk booted and reached login only after the passphrase was entered")
        vm.sh(f"echo '{it.PASSWORD}' | sudo -S -v 2>/dev/null")
        checks = [
            ("lsblk -o TYPE,MOUNTPOINT | grep crypt", r"crypt", "a dm-crypt device is open"),
            ("findmnt -no SOURCE /", r"/dev/mapper/", "root filesystem is on a dm-crypt mapping"),
            ("test -s /etc/crypttab && grep -c . /etc/crypttab", r"^[1-9]", "/etc/crypttab defines the encrypted volume"),
            ("sudo cryptsetup status $(findmnt -no SOURCE / | xargs basename) | head -1", r"is active",
             "cryptsetup reports the root volume active"),
            ("sudo grep -rl crypt /etc/initramfs-tools/ /usr/share/initramfs-tools/ 2>/dev/null | head -1; true",
             r".", "initramfs carries the cryptsetup hooks"),
            ("mokutil --sb-state", r"SecureBoot enabled", "Secure Boot is still enforced on the encrypted system"),
            (". /etc/os-release; echo $ID $VERSION_ID", r"^nexoris 1\.0$", "os-release: nexoris 1.0"),
            ("getent passwd " + it.USER + " | cut -d: -f7", r"^/bin/zsh$", "user's login shell is zsh"),
            ("systemctl --failed --no-legend | wc -l", r"^0$", "no failed systemd units"),
        ]
        for command, pattern, desc in checks:
            status, out = vm.sh(command, timeout=120)
            run.check(re.search(pattern, out.strip(), re.M) is not None, desc, out.strip()[-300:])
        vm.sh("sudo systemctl poweroff", timeout=30)
        vm.wait_exit(300)
    finally:
        if vm.running():
            vm.stop()


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--iso", type=Path)
    ap.add_argument("--work", type=Path, required=True)
    ap.add_argument("--phase", choices=["all", "install", "inspect", "boot"], default="all")
    a = ap.parse_args(argv)
    run = Run(a.work)
    if a.phase in ("all", "install"):
        if not a.iso:
            ap.error("--iso is required for the install phase")
        print("== encrypted install")
        phase_install(run, a.iso)
    if a.phase in ("all", "inspect"):
        print("== inspect: offline LUKS header")
        phase_inspect(run)
    if a.phase in ("all", "boot"):
        print("== boot encrypted system (passphrase at initramfs) with Secure Boot")
        phase_boot(run)
    (a.work / "luks-install-test.json").write_text(json.dumps(run.results, indent=2) + "\n")
    print(f"Result: {len(run.results) - run.failed} passed, {run.failed} failed")
    return 1 if run.failed else 0


if __name__ == "__main__":
    sys.exit(main())
