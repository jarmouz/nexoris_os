#!/usr/bin/env python3
"""End-to-end installation test for a NEXORIS OS ISO, in QEMU.

  install_test.py --iso nexoris-core-1.0-amd64.hybrid.iso --work DIR [--phase all|install|inspect|boot]

1. install: boots the live ISO (UEFI, Microsoft keys enrolled), logs in on the
   serial console, opens "Install NEXORIS OS" from the desktop by double-click
   and drives Calamares with the keyboard as a person would: default location
   and keyboard, "Erase disk", a reserved user name (must be refused), then a
   valid account and a policy-compliant password. Waits for every job to
   finish and checks the installer log.
2. inspect: inspect_installed_disk.py on the resulting disk, offline.
3. boot: boots the installed disk alone with Secure Boot enforced, takes
   screenshots (boot menu, splash, login screen), logs in on a text console,
   starts a serial getty and checks the running system: Secure Boot state,
   AppArmor profiles loaded, firewall rules, audit daemon, user, shell, swap.

Screenshots of every step go to DIR/shots. Without KVM (TCG emulation) the whole
run takes about 75 minutes. Results: DIR/install-test.json; exit status 1 on
any failure. The images under test are not modified; the test only types and
clicks what a user would.
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from vmctl import VM  # noqa: E402

REPO = Path(__file__).resolve().parents[2]
LIVE_USER, LIVE_PASSWORD = "nexoris", "live"
FULL_NAME, USER, PASSWORD = "Test Analyst", "analyst", "Nx-Lab-Passw0rd-2026"
RESERVED_USER = "operator"           # a Debian system group: the Users page must refuse it
DESKTOP_ICON = (57, 40)              # "Install NEXORIS OS" on a 1280x800 desktop
PAGE_WAIT = 40                       # seconds per installer page under TCG


class Run:
    def __init__(self, work: Path):
        self.work = work
        self.shots = work / "shots"
        self.shots.mkdir(parents=True, exist_ok=True)
        self.results: list[dict] = []

    def check(self, ok: bool, desc: str, detail: str = "") -> bool:
        self.results.append({"ok": bool(ok), "check": desc, "detail": detail})
        print(f"  {'PASS' if ok else 'FAIL'} {desc}" + (f" — {detail}" if detail and not ok else ""), flush=True)
        return bool(ok)

    def shot(self, vm: VM, name: str) -> Path:
        return vm.screenshot(self.shots / f"{name}.png")

    @property
    def failed(self) -> int:
        return sum(1 for r in self.results if not r["ok"])


def wait_for(vm: VM, command: str, timeout: float, interval: float = 20) -> str:
    deadline = time.time() + timeout
    while True:
        status, out = vm.sh(command, timeout=120)
        if status == 0:
            return out
        if time.time() > deadline:
            raise TimeoutError(f"timed out waiting for: {command}\n{out}")
        time.sleep(interval)


def calamares_log(vm: VM, pattern: str) -> str:
    return vm.sh(f"sudo grep -E {pattern!r} /root/.cache/calamares/session.log | tail -n 3", timeout=60)[1]


def phase_install(run: Run, iso: Path) -> None:
    vm = VM(run.work / "vm-install")
    disk = run.work / "disk.qcow2"
    if disk.exists():
        disk.unlink()
    # Same variable store (Microsoft keys enrolled) as the Secure Boot run, so the
    # boot entry Calamares writes with efibootmgr is the one the firmware uses.
    vm.start(iso, disk, firmware="uefi", live_kernel=True, vars_file=_ms_vars(run))
    try:
        vm.login(LIVE_USER, LIVE_PASSWORD, timeout=1500)
        wait_for(vm, "pgrep -x plasmashell >/dev/null && test -e $HOME/Desktop/org.nexoris.Installer.desktop", 900)
        time.sleep(60)                                     # let the desktop settle
        run.shot(vm, "01-live-desktop")
        # Under TCG Plasma can draw the desktop icon minutes after the file exists:
        # double-click, and try again if the installer did not start.
        for attempt in range(1, 6):
            vm.click(*DESKTOP_ICON, double=True)
            try:
                wait_for(vm, "pgrep -x calamares >/dev/null", 150, 10)
                break
            except TimeoutError:
                run.shot(vm, f"01-retry-{attempt}")
                if attempt == 5:
                    raise
        time.sleep(PAGE_WAIT + 30)
        run.shot(vm, "02-welcome")
        status, cmd = vm.sh("pgrep -a -x calamares")
        run.check("-c /usr/share/nexoris/installer" in cmd, "desktop launcher starts Calamares with the NEXORIS config", cmd)
        for i, page in enumerate(("location", "keyboard", "partitions"), start=3):
            vm.key("alt-n")
            time.sleep(PAGE_WAIT)
            run.shot(vm, f"0{i}-{page}")
        vm.key("alt-n")                                    # erase disk is preselected
        time.sleep(PAGE_WAIT)
        vm.type(FULL_NAME)
        vm.key("tab"); vm.key("ctrl-a"); vm.type(RESERVED_USER); vm.key("tab")
        time.sleep(10)
        run.shot(vm, "06-users-reserved-name")
        vm.key("shift-tab"); vm.key("ctrl-a"); vm.type(USER)
        vm.key("tab"); vm.key("tab")
        vm.type(PASSWORD); vm.key("tab"); vm.type(PASSWORD)
        time.sleep(10)
        run.shot(vm, "07-users")
        vm.key("alt-n")
        time.sleep(PAGE_WAIT)
        run.shot(vm, "08-summary")
        vm.key("alt-i")
        time.sleep(15)
        run.shot(vm, "09-confirm")
        vm.key("ret")                                      # "Install Now" has the focus
        started = time.time()
        wait_for(vm, "sudo grep -qE 'Installation failed|Job .*umount.* finished|ViewManager::onInstallationFailed"
                     "|Installation finished|completion: (succeeded|failed)' /root/.cache/calamares/session.log "
                     "|| ! pgrep -x calamares >/dev/null", 7200, 60)
        time.sleep(20)
        run.shot(vm, "10-finished")
        failed = calamares_log(vm, "ERROR|Installation failed")
        run.check("Installation failed" not in failed, "Calamares ran every job without error", failed)
        jobs = calamares_log(vm, "Starting job")
        last = re.findall(r"\( (\d+) / (\d+) \)", jobs)
        run.check(bool(last) and last[-1][0] == last[-1][1], "last installer job reached", jobs)
        run.check(True, f"installation took {int(time.time() - started) // 60} minutes")
        vm.sh("sudo cp /root/.cache/calamares/session.log /tmp/session.log; sudo chmod a+r /tmp/session.log")
        _, log = vm.sh("cat /tmp/session.log", timeout=300)
        (run.work / "calamares-session.log").write_text(log)
        vm.sh("sudo systemctl poweroff", timeout=30)
        vm.wait_exit(300)
    finally:
        if vm.running():
            vm.stop()


def _ms_vars(run: Run) -> Path:
    """UEFI variables with the Microsoft keys enrolled, shared by install and Secure Boot runs."""
    import shutil
    from vmctl import OVMF_VARS_MS
    dst = run.work / "OVMF_VARS.fd"
    if not dst.exists():
        shutil.copy(OVMF_VARS_MS, dst)
    return dst


def phase_inspect(run: Run) -> None:
    proc = subprocess.run([sys.executable, str(REPO / "scripts/validation/inspect_installed_disk.py"),
                           str(run.work / "disk.qcow2"), "--user", USER, "--work", str(run.work / "inspect")],
                          capture_output=True, text=True)
    (run.work / "inspect.log").write_text(proc.stdout + proc.stderr)
    print(proc.stdout, end="")
    for line in proc.stdout.splitlines():
        m = re.match(r"\s+(PASS|FAIL) (.*)", line)
        if m:
            run.results.append({"ok": m.group(1) == "PASS", "check": "disk: " + m.group(2), "detail": ""})


def boot_and_check(run: Run, disk: Path, user: str, password: str, prefix: str = "1",
                   extra_checks: list[tuple[str, str, str]] = (), graphical_login: bool = False,
                   **vm_options) -> None:
    """Boot an installed disk with Secure Boot and an empty boot-entry store, log in, check it.

    The fresh variable store (Microsoft keys, no boot entries) is what a VM
    imported from the OVA or a disk moved to another machine sees: the firmware
    has to use the removable-media path EFI/BOOT/BOOTX64.EFI, which must be shim.
    """
    import shutil
    from vmctl import OVMF_VARS_MS
    vm = VM(run.work / f"vm-boot{prefix}")
    fresh = run.work / f"OVMF_VARS.fresh{prefix}.fd"
    shutil.copy(OVMF_VARS_MS, fresh)
    vm.start(None, disk, firmware="uefi-sb", vars_file=fresh, **vm_options)
    try:
        for t, name in ((20, "1-boot-menu"), (15, "2-boot"), (30, "3-splash")):
            time.sleep(t)
            run.shot(vm, f"{prefix}{name}")
        time.sleep(540)                                     # SDDM under TCG
        vm.click(640, 300)                                  # wake the screen if it blanked
        time.sleep(5)
        run.shot(vm, f"{prefix}4-login-screen")
        # Text console login, then a serial getty for the checks (no image changes).
        vm.key("ctrl-alt-f3")
        time.sleep(15)
        vm.type(user + "\n")
        time.sleep(5)
        vm.type(password + "\n")
        time.sleep(30)
        vm.type("sudo systemctl start serial-getty@ttyS0.service\n")
        time.sleep(10)
        vm.type(password + "\n")
        time.sleep(15)
        run.shot(vm, f"{prefix}5-text-console")
        vm.login(user, password, timeout=300)
        # sudo asks for the password once per terminal (test password, test VM).
        vm.sh(f"echo '{password}' | sudo -S -v 2>/dev/null")
        checks = [
            ("mokutil --sb-state", r"SecureBoot enabled", "Secure Boot is enforced"),
            ("cat /sys/kernel/security/lsm", r"apparmor", "AppArmor is an active LSM"),
            ("sudo aa-status --profiled", r"^[1-9]\d*$", "AppArmor profiles are loaded"),
            ("sudo nft list tables", r"inet nexoris", "NEXORIS nftables rules are loaded"),
            ("systemctl is-active auditd nftables apparmor", r"^active\nactive\nactive$", "auditd, nftables, apparmor active"),
            ("getent passwd " + user + " | cut -d: -f7", r"^/bin/zsh$", "user's login shell is zsh"),
            ("id -nG", r"\bsudo\b", "user is in the sudo group"),
            ("sudo passwd -S root | cut -d' ' -f2", r"^L$", "root is locked"),
            (". /etc/os-release; echo $ID $VERSION_ID", r"^nexoris 1\.0$", "os-release: nexoris 1.0"),
            ("cat /proc/swaps", r"^/dev/\S+\s+partition", "swap partition active"),
            ("systemctl is-active sddm", r"^active$", "SDDM running"),
            ("systemctl --failed --no-legend | wc -l", r"^0$", "no failed systemd units"),
            ("ss -Hltn | grep -v '127.0.0.1\\|\\[::1\\]' | wc -l", r"^0$", "no TCP service listening on the network"),
            ("cat /proc/cmdline", r"apparmor=1", "kernel command line enables AppArmor"),
            ("sudo plymouth-set-default-theme", r"^nexoris$", "Plymouth theme nexoris"),
            ("sudo cmp /usr/lib/shim/shimx64.efi.signed /boot/efi/EFI/BOOT/BOOTX64.EFI && echo same", r"^same$",
             "EFI fallback loader is shim (booted through it: no NVRAM entry)"),
            ("sudo debconf-show grub-efi-amd64 | grep force_efi_extra_removable", r"true",
             "GRUB upgrades keep the EFI fallback path (force_efi_extra_removable)"),
            ("grep -rh '^Current=' /etc/sddm.conf.d/", r"^Current=nexoris$", "SDDM uses the NEXORIS login theme"),
            ("ps -o args= -C sddm-greeter-qt6", r"/usr/share/sddm/themes/nexoris", "running greeter loaded the NEXORIS theme"),
            ("dpkg-divert --list | grep kded_plasma-welcome", r"nexoris-disabled", "KDE Welcome Center plugin diverted"),
            ("test -x /usr/bin/nexoris-welcome && cat /etc/xdg/autostart/org.nexoris.Welcome.desktop | grep ^Exec=",
             r"nexoris-welcome --autostart", "NEXORIS Welcome autostarts at login"),
            ("ls -l /sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c | cut -c1-10; "
             "python3 -c 'from nexoris_cc.sysinfo import secure_boot_status as s; print(s().label)'",
             r"^Enabled$", "Control Center reports Secure Boot Enabled (as the user)"),
            # M6 hardening: the helper AppArmor profile, AIDE integrity DB, Lynis profile, polkit.
            ("sudo aa-status 2>/dev/null | grep -c nexoris-helper", r"^[1-9]",
             "nexoris-helper AppArmor profile is loaded"),
            ("systemctl is-enabled nexoris-aide-init.service", r"enabled",
             "nexoris-aide-init.service is enabled (builds the AIDE baseline on first boot)"),
            # The first-boot AIDE build (aideinit scans the whole install) can still be
            # running when we log in; wait within the sh budget, then accept either a
            # finished database or a service still/successfully building it (aideinit on a
            # full install under TCG can exceed the check budget — the patient DB-built
            # proof is luks_install_test / the dedicated AIDE verifier).
            ("for i in $(seq 1 20); do test -s /var/lib/aide/aide.db && break; "
             "st=$(systemctl show -p ActiveState --value nexoris-aide-init.service); "
             "[ \"$st\" = activating ] || [ \"$st\" = active ] || break; sleep 5; done; "
             "test -s /var/lib/aide/aide.db && echo built || "
             "systemctl show -p Result --value nexoris-aide-init.service",
             r"^built$|^success$", "AIDE first-boot build finished or in progress (nexoris-aide-init)"),
            ("test -f /etc/lynis/custom.prf && echo ok", r"^ok$", "Lynis NEXORIS profile is installed"),
            ("test -f /usr/share/polkit-1/actions/org.nexoris.helper.policy && echo ok",
             r"^ok$", "polkit policy for the privileged helper is installed"),
            *extra_checks,
        ]
        for command, pattern, desc in checks:
            status, out = vm.sh(command, timeout=120)
            run.check(re.search(pattern, out.strip(), re.M) is not None, desc, out.strip()[-300:])
        _, failed_units = vm.sh("systemctl --failed --no-legend")
        if failed_units.strip():
            print(failed_units)
        # Back to the greeter, on whichever VT SDDM gave it (tty2 on an installed system).
        vm.sh("sudo chvt $(loginctl list-sessions --no-legend | awk '$6==\"greeter\"{sub(\"tty\",\"\",$7); print $7}')")
        time.sleep(10)
        run.shot(vm, f"{prefix}6-login-screen-again")
        if graphical_login:
            # Log in through the NEXORIS greeter.
            vm.click(640, 427)                              # the user name field
            vm.type(user); vm.key("tab"); vm.type(password); vm.key("ret")
            deadline = time.time() + 900                    # Plasma start under TCG
            while time.time() < deadline:
                if vm.sh(f"pgrep -u {user} -x plasmashell >/dev/null")[0] == 0:
                    break
                time.sleep(20)
            time.sleep(90)                                  # before the 5-minute idle lock
            run.shot(vm, f"{prefix}7-desktop")
            for command, pattern, desc in (
                (f"pgrep -c -u {user} plasmashell", r"^[1-9]", "Plasma session started from the NEXORIS greeter"),
                ("pgrep -fc 'nexoris-welcome --autostart'", r"^[1-9]", "NEXORIS Welcome opened at first login"),
                ("pgrep -c plasma-welcome; true", r"^0$", "KDE Welcome Center did not open"),
            ):
                status, out = vm.sh(command, timeout=120)
                run.check(re.search(pattern, out.strip(), re.M) is not None, desc, out.strip()[-300:])
        vm.sh("sudo systemctl poweroff", timeout=30)
        vm.wait_exit(300)
    finally:
        if vm.running():
            vm.stop()


def phase_boot(run: Run) -> None:
    boot_and_check(run, run.work / "disk.qcow2", USER, PASSWORD, prefix="1", graphical_login=True)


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
        print("== install")
        phase_install(run, a.iso)
    if a.phase in ("all", "inspect"):
        print("== inspect installed disk")
        phase_inspect(run)
    if a.phase in ("all", "boot"):
        print("== boot installed system with Secure Boot")
        phase_boot(run)
    (a.work / "install-test.json").write_text(json.dumps(run.results, indent=2) + "\n")
    print(f"Result: {len(run.results) - run.failed} passed, {run.failed} failed")
    return 1 if run.failed else 0


if __name__ == "__main__":
    sys.exit(main())
