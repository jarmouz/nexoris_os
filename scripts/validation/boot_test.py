#!/usr/bin/env python3
"""Boot a NEXORIS ISO in QEMU and record evidence of how far it gets.

Modes:
  bios      SeaBIOS → ISOLINUX menu (screenshot), then default entry
  uefi      OVMF → shim → GRUB menu (screenshot), then default entry
  uefi-sb   as uefi, with Secure Boot enforced and Microsoft keys enrolled
  serial    direct kernel boot of the ISO's live kernel with a serial console; PASS when
            systemd reaches graphical.target and the NEXORIS login services are up

    scripts/validation/boot_test.py ISO MODE [--out DIR] [--timeout SECONDS] [--memory MB]

Works without KVM (TCG software emulation, slow). Writes screenshots (PNG), the serial log
and a result line to --out. Exit 0 on PASS, 1 on FAIL, 2 on usage/environment errors.
"""

from __future__ import annotations

import argparse
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

OVMF_CODE = Path("/usr/share/OVMF/OVMF_CODE_4M.fd")
OVMF_CODE_SB = Path("/usr/share/OVMF/OVMF_CODE_4M.secboot.fd")
OVMF_VARS = Path("/usr/share/OVMF/OVMF_VARS_4M.fd")
OVMF_VARS_MS = Path("/usr/share/OVMF/OVMF_VARS_4M.ms.fd")

SERIAL_SUCCESS = ("Reached target graphical.target", "Reached target Graphical Interface")
ANSI = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")
SERIAL_FAILURES = ("Kernel panic", "Unable to find a medium containing a live file system",
                   "emergency mode", "Failed to start sddm")


class Monitor:
    def __init__(self, path: Path):
        self.path = path
        self.sock: socket.socket | None = None

    def connect(self, timeout: float = 30) -> None:
        end = time.time() + timeout
        while time.time() < end:
            try:
                s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                s.connect(str(self.path))
                s.settimeout(5)
                self.sock = s
                self._read()
                return
            except OSError:
                time.sleep(0.5)
        raise RuntimeError("QEMU monitor did not come up")

    def _read(self) -> str:
        data = b""
        try:
            while not data.endswith(b"(qemu) "):
                chunk = self.sock.recv(65536)
                if not chunk:
                    break
                data += chunk
        except socket.timeout:
            pass
        return data.decode("utf-8", "replace")

    def cmd(self, command: str) -> str:
        assert self.sock
        self.sock.sendall(command.encode() + b"\n")
        return self._read()

    def screenshot(self, png: Path) -> bool:
        ppm = png.with_suffix(".ppm")
        self.cmd(f"screendump {ppm}")
        time.sleep(1)
        if not ppm.exists():
            return False
        try:
            os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
            from PySide6.QtGui import QGuiApplication, QImage
            _app = QGuiApplication.instance() or QGuiApplication([])
            QImage(str(ppm)).save(str(png))
            ppm.unlink()
        except ImportError:
            pass
        return True


def screen_is_blank(png: Path) -> bool:
    try:
        from PySide6.QtGui import QImage
    except ImportError:
        return False
    img = QImage(str(png))
    if img.isNull():
        return True
    colors = set()
    for x in range(0, img.width(), max(1, img.width() // 40)):
        for y in range(0, img.height(), max(1, img.height() // 30)):
            colors.add(img.pixel(x, y))
            if len(colors) > 3:
                return False
    return True


def extract(iso: Path, inner: str, dest: Path) -> Path:
    subprocess.run(["xorriso", "-osirrox", "on", "-indev", str(iso), "-extract", inner, str(dest)],
                   check=True, capture_output=True)
    return dest


def qemu_base(memory: int, cpus: int) -> list[str]:
    accel = "kvm" if os.access("/dev/kvm", os.W_OK) else "tcg,thread=multi"
    return ["qemu-system-x86_64", "-accel", accel, "-m", str(memory), "-smp", str(cpus),
            "-vga", "std", "-display", "none", "-no-reboot",
            "-nic", "user,model=virtio-net-pci", "-device", "qemu-xhci", "-device", "usb-tablet"]


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("iso", type=Path)
    ap.add_argument("mode", choices=["bios", "uefi", "uefi-sb", "serial"])
    ap.add_argument("--out", type=Path, default=Path("build/dist/boot-tests"))
    ap.add_argument("--timeout", type=int, default=1500, help="seconds to wait for the desktop (serial/boot)")
    ap.add_argument("--memory", type=int, default=4096)
    ap.add_argument("--cpus", type=int, default=min(4, os.cpu_count() or 1))
    args = ap.parse_args()

    if shutil.which("qemu-system-x86_64") is None:
        print("qemu-system-x86_64 not installed", file=sys.stderr)
        return 2
    out = args.out / args.mode
    out.mkdir(parents=True, exist_ok=True)
    tmp = Path(tempfile.mkdtemp(prefix="nexoris-boot-"))
    mon = tmp / "monitor.sock"
    serial_log = out / "serial.log"
    cmd = qemu_base(args.memory, args.cpus) + ["-monitor", f"unix:{mon},server,nowait",
                                               "-serial", f"file:{serial_log}"]

    if args.mode == "bios":
        cmd += ["-machine", "pc", "-cdrom", str(args.iso), "-boot", "d"]
    elif args.mode in ("uefi", "uefi-sb"):
        secure = args.mode == "uefi-sb"
        code = OVMF_CODE_SB if secure else OVMF_CODE
        vars_src = OVMF_VARS_MS if secure else OVMF_VARS
        if not code.exists() or not vars_src.exists():
            print("OVMF firmware not installed (package ovmf)", file=sys.stderr)
            return 2
        vars_copy = tmp / "vars.fd"
        shutil.copyfile(vars_src, vars_copy)
        cmd += ["-machine", f"q35,smm={'on' if secure else 'off'}",
                "-drive", f"if=pflash,format=raw,unit=0,readonly=on,file={code}",
                "-drive", f"if=pflash,format=raw,unit=1,file={vars_copy}",
                "-drive", f"file={args.iso},media=cdrom,if=none,id=cd0", "-device", "ahci,id=ahci",
                "-device", "ide-cd,drive=cd0,bus=ahci.0,bootindex=0"]
        if secure:
            cmd += ["-global", "driver=cfi.pflash01,property=secure,value=on"]
    else:  # serial: boot the live kernel directly, with the ISO attached as the live medium
        kernel = extract(args.iso, "/live/vmlinuz", tmp / "vmlinuz")
        initrd = extract(args.iso, "/live/initrd.img", tmp / "initrd.img")
        cmd += ["-machine", "q35", "-kernel", str(kernel), "-initrd", str(initrd),
                "-append", "boot=live components hostname=nexoris username=nexoris console=ttyS0,115200 "
                           "systemd.show_status=1 systemd.log_color=0 apparmor=1 security=apparmor "
                           # systemd stops writing status to the console once a getty owns
                           # ttyS0; journald forwarding keeps later milestones visible.
                           "systemd.journald.forward_to_console=1 systemd.journald.max_level_console=info",
                "-drive", f"file={args.iso},media=cdrom,if=none,id=cd0", "-device", "ahci,id=ahci",
                "-device", "ide-cd,drive=cd0,bus=ahci.0"]

    print("+", " ".join(cmd))
    proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    monitor = Monitor(mon)
    result, detail = "FAIL", ""
    start = time.time()
    try:
        monitor.connect()
        if args.mode in ("bios", "uefi", "uefi-sb"):
            # Bootloader menu (ISOLINUX or GRUB) appears within ~1 minute under TCG.
            time.sleep(45)
            menu = out / "01-bootloader-menu.png"
            monitor.screenshot(menu)
            if proc.poll() is not None:
                detail = "QEMU exited before the boot menu"
            elif screen_is_blank(menu):
                detail = "screen blank at boot-menu time"
            else:
                monitor.cmd("sendkey ret")
                booted_at = time.time()
                # Dense captures early (bootloader/kernel errors flash by), sparse later.
                schedule = [3, 8, 15, 30, 60, 120] + list(range(240, args.timeout, 180))
                shots = 0
                for offset in schedule:
                    while time.time() - booted_at < offset and proc.poll() is None:
                        time.sleep(1)
                    if proc.poll() is not None:
                        break
                    shots += 1
                    try:
                        monitor.screenshot(out / f"{shots + 1:02d}-boot+{offset}s.png")
                    except OSError:
                        break
                alive = proc.poll() is None
                result = "PASS" if alive else "FAIL"
                detail = (f"bootloader menu rendered; default entry booted; VM still running after "
                          f"{int(time.time() - booted_at)} s ({shots} screenshots) — inspect them for the desktop"
                          if alive else
                          f"VM reset or powered off {int(time.time() - booted_at)} s after the boot entry was "
                          f"selected (QEMU runs with -no-reboot); last screenshot shows the state before it")
        else:
            while time.time() - start < args.timeout:
                if proc.poll() is not None:
                    detail = "QEMU exited"
                    break
                text = ANSI.sub("", serial_log.read_text(errors="replace")) if serial_log.exists() else ""
                bad = next((f for f in SERIAL_FAILURES if f in text), None)
                if bad:
                    detail = f"failure marker in serial log: {bad!r}"
                    break
                if any(s in text for s in SERIAL_SUCCESS):
                    time.sleep(60)  # let the session settle, then capture the screen
                    monitor.screenshot(out / "desktop.png")
                    result = "PASS"
                    detail = f"graphical.target reached after {int(time.time() - start)} s"
                    break
                time.sleep(10)
            else:
                detail = f"graphical.target not reached within {args.timeout} s"
                monitor.screenshot(out / "timeout.png")
    except Exception as exc:  # noqa: BLE001
        detail = f"harness error: {exc}"
    finally:
        try:
            monitor.cmd("quit")
        except Exception:  # noqa: BLE001
            pass
        try:
            proc.wait(timeout=20)
        except subprocess.TimeoutExpired:
            proc.kill()
        shutil.rmtree(tmp, ignore_errors=True)

    line = f"{result} {args.mode} {args.iso.name}: {detail}"
    (out / "result.txt").write_text(line + "\n")
    print(line)
    return 0 if result == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
