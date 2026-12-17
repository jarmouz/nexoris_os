#!/usr/bin/env python3
"""Drive a QEMU virtual machine for NEXORIS OS installation and boot tests.

The VM keeps running between invocations; state (QMP and serial sockets, PID,
logs) lives in a state directory. Usable as a library (class VM) or a CLI:

  vmctl.py start   --state DIR --iso NEXORIS.iso --disk disk.qcow2 [--firmware uefi|uefi-sb|bios] [--live-kernel]
  vmctl.py screenshot --state DIR out.png
  vmctl.py key     --state DIR alt-n ret tab ...
  vmctl.py type    --state DIR "text to type"
  vmctl.py click   --state DIR X Y [--double] [--screen 1280x800]
  vmctl.py login   --state DIR USER PASSWORD          # serial console login
  vmctl.py sh      --state DIR "command"              # run in the serial shell, print output and exit code
  vmctl.py stop    --state DIR

Input goes through QMP (keyboard qcodes; an absolute USB tablet for the mouse).
Commands run on the serial console, which the live system only offers when the
kernel command line has console=ttyS0 (--live-kernel boots the live kernel
directly with that option; images are not modified for testing).
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import signal
import socket
import subprocess
import sys
import time
from pathlib import Path

OVMF_CODE = Path("/usr/share/OVMF/OVMF_CODE_4M.fd")
OVMF_CODE_SB = Path("/usr/share/OVMF/OVMF_CODE_4M.secboot.fd")
OVMF_VARS = Path("/usr/share/OVMF/OVMF_VARS_4M.fd")
OVMF_VARS_MS = Path("/usr/share/OVMF/OVMF_VARS_4M.ms.fd")
ANSI = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]|\x1b[()][A-Za-z0-9]|\r")
LIVE_APPEND = ("boot=live components quiet splash hostname=nexoris username=nexoris user-fullname=NEXORIS "
               "locales=en_US.UTF-8 apparmor=1 security=apparmor console=ttyS0,115200 console=tty0")

# Characters to QEMU qcodes (US layout).
_SHIFTED = {"!": "1", "@": "2", "#": "3", "$": "4", "%": "5", "^": "6", "&": "7", "*": "8", "(": "9", ")": "0",
            "_": "minus", "+": "equal", "{": "bracket_left", "}": "bracket_right", ":": "semicolon",
            '"': "apostrophe", "<": "comma", ">": "dot", "?": "slash", "|": "backslash", "~": "grave_accent"}
_PLAIN = {"-": "minus", "=": "equal", "[": "bracket_left", "]": "bracket_right", ";": "semicolon",
          "'": "apostrophe", ",": "comma", ".": "dot", "/": "slash", "\\": "backslash", "`": "grave_accent",
          " ": "spc", "\n": "ret", "\t": "tab"}


def char_to_keys(ch: str) -> list[str]:
    if ch.isalpha() and ch.isascii():
        return ["shift", ch.lower()] if ch.isupper() else [ch]
    if ch.isdigit():
        return [ch]
    if ch in _PLAIN:
        return [_PLAIN[ch]]
    if ch in _SHIFTED:
        return ["shift", _SHIFTED[ch]]
    raise ValueError(f"cannot type {ch!r}")


class VM:
    def __init__(self, state: Path):
        self.state = Path(state)
        self.qmp_path = self.state / "qmp.sock"
        self.serial_path = self.state / "serial.sock"
        self.serial_log = self.state / "serial.log"

    # ---------------------------------------------------------------- lifecycle
    def start(self, iso: Path | None, disk: Path | None, firmware: str = "uefi", live_kernel: bool = False,
              memory: int = 4096, cpus: int = 4, disk_size: str = "40G", vars_file: Path | None = None,
              disk_bus: str = "virtio", nic: str = "virtio-net-pci") -> None:
        """disk_bus "sata" and nic "e1000" give the hardware an imported OVA gets in VMware/VirtualBox."""
        self.state.mkdir(parents=True, exist_ok=True)
        for p in (self.qmp_path, self.serial_path):
            p.unlink(missing_ok=True)
        accel = "kvm" if os.access("/dev/kvm", os.R_OK | os.W_OK) else "tcg,thread=multi"
        cmd = ["qemu-system-x86_64", "-accel", accel, "-m", str(memory), "-smp", str(cpus), "-machine", "q35",
               "-vga", "std", "-display", "none", "-no-reboot",
               "-nic", f"user,model={nic}", "-device", "qemu-xhci", "-device", "usb-tablet",
               "-qmp", f"unix:{self.qmp_path},server=on,wait=off",
               "-chardev", f"socket,id=ser0,path={self.serial_path},server=on,wait=off,logfile={self.serial_log},"
                           "logappend=on",
               "-serial", "chardev:ser0"]
        if firmware in ("uefi", "uefi-sb"):
            secure = firmware == "uefi-sb"
            code = OVMF_CODE_SB if secure else OVMF_CODE
            vars_copy = vars_file or (self.state / "OVMF_VARS.fd")
            if not vars_copy.exists():
                shutil.copy(OVMF_VARS_MS if secure else OVMF_VARS, vars_copy)
            cmd += ["-drive", f"if=pflash,format=raw,unit=0,readonly=on,file={code}",
                    "-drive", f"if=pflash,format=raw,unit=1,file={vars_copy}"]
            if secure:
                cmd += ["-global", "driver=cfi.pflash01,property=secure,value=on"]
        if disk is not None:
            if not disk.exists():
                subprocess.run(["qemu-img", "create", "-f", "qcow2", str(disk), disk_size], check=True,
                               stdout=subprocess.DEVNULL)
            if disk_bus == "sata":
                cmd += ["-drive", f"file={disk},if=none,id=hd0,format=qcow2,cache=writeback",
                        "-device", "ahci,id=sata0", "-device", "ide-hd,drive=hd0,bus=sata0.0"]
            else:
                cmd += ["-drive", f"file={disk},if=virtio,format=qcow2,cache=writeback"]
        if iso is not None:
            cmd += ["-drive", f"file={iso},media=cdrom,if=none,id=cd0,readonly=on",
                    "-device", "ahci,id=ahci", "-device", "ide-cd,drive=cd0,bus=ahci.0"]
            if live_kernel:
                for name in ("vmlinuz", "initrd.img"):
                    subprocess.run(["xorriso", "-osirrox", "on", "-indev", str(iso), "-extract",
                                    f"/live/{name}", str(self.state / name)], check=True,
                                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                cmd += ["-kernel", str(self.state / "vmlinuz"), "-initrd", str(self.state / "initrd.img"),
                        "-append", LIVE_APPEND]
        (self.state / "cmdline.txt").write_text(" ".join(cmd) + "\n")
        log = open(self.state / "qemu.log", "ab")
        proc = subprocess.Popen(cmd, stdout=log, stderr=subprocess.STDOUT, start_new_session=True)
        (self.state / "qemu.pid").write_text(str(proc.pid))
        for _ in range(100):
            if self.qmp_path.exists():
                return
            if proc.poll() is not None:
                raise RuntimeError(f"QEMU exited: {(self.state / 'qemu.log').read_text()[-2000:]}")
            time.sleep(0.1)
        raise RuntimeError("QMP socket did not appear")

    def pid(self) -> int | None:
        try:
            pid = int((self.state / "qemu.pid").read_text())
            os.kill(pid, 0)
            return pid
        except (FileNotFoundError, ValueError, ProcessLookupError):
            return None

    def running(self) -> bool:
        return self.pid() is not None

    def stop(self, timeout: float = 30) -> None:
        try:
            self.qmp("quit")
        except OSError:
            pass
        pid = self.pid()
        deadline = time.time() + timeout
        while pid and time.time() < deadline and self.running():
            time.sleep(0.5)
        if self.running():
            os.kill(self.pid(), signal.SIGKILL)

    def wait_exit(self, timeout: float) -> bool:
        deadline = time.time() + timeout
        while time.time() < deadline:
            if not self.running():
                return True
            time.sleep(2)
        return False

    # ---------------------------------------------------------------- QMP
    def qmp(self, command: str, **arguments):
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
            s.settimeout(60)
            s.connect(str(self.qmp_path))
            f = s.makefile("rwb")
            json.loads(f.readline())                     # greeting
            for cmd in ({"execute": "qmp_capabilities"}, {"execute": command, "arguments": arguments}):
                f.write(json.dumps(cmd).encode() + b"\n")
                f.flush()
                while True:
                    reply = json.loads(f.readline())
                    if "return" in reply or "error" in reply:
                        break                            # skip asynchronous events
                if "error" in reply:
                    raise RuntimeError(f"QMP {cmd['execute']}: {reply['error']}")
            return reply["return"]

    def screenshot(self, out: Path) -> Path:
        out = Path(out).resolve()
        out.parent.mkdir(parents=True, exist_ok=True)
        self.qmp("screendump", filename=str(out), format="png")
        return out

    def key(self, combo: str, hold_ms: int = 60) -> None:
        """Press a combination such as 'alt-n', 'ret' or 'ctrl-alt-t'."""
        keys = [{"type": "qcode", "data": k} for k in combo.split("-")] if combo != "minus" else \
               [{"type": "qcode", "data": "minus"}]
        self.qmp("send-key", keys=keys, **{"hold-time": hold_ms})
        time.sleep(0.15)

    def type(self, text: str, delay: float = 0.08) -> None:
        for ch in text:
            keys = char_to_keys(ch)
            self.qmp("send-key", keys=[{"type": "qcode", "data": k} for k in keys], **{"hold-time": 40})
            time.sleep(delay)

    def click(self, x: int, y: int, screen=(1280, 800), double: bool = False, button: str = "left") -> None:
        ax, ay = int(x * 32767 / (screen[0] - 1)), int(y * 32767 / (screen[1] - 1))
        move = [{"type": "abs", "data": {"axis": "x", "value": ax}},
                {"type": "abs", "data": {"axis": "y", "value": ay}}]
        self.qmp("input-send-event", events=move)
        time.sleep(0.3)
        for _ in range(2 if double else 1):
            self.qmp("input-send-event", events=[{"type": "btn", "data": {"down": True, "button": button}}])
            time.sleep(0.08)
            self.qmp("input-send-event", events=[{"type": "btn", "data": {"down": False, "button": button}}])
            time.sleep(0.12)

    # ---------------------------------------------------------------- serial console
    def _serial(self):
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.connect(str(self.serial_path))
        s.settimeout(0.5)
        return s

    @staticmethod
    def _read_until(s, patterns, timeout: float) -> str:
        buf = ""
        deadline = time.time() + timeout
        while time.time() < deadline:
            try:
                chunk = s.recv(65536)
                if not chunk:
                    break
                buf += chunk.decode(errors="replace")
            except socket.timeout:
                pass
            clean = ANSI.sub("", buf)
            for pat in patterns:
                if re.search(pat, clean):
                    return clean
        raise TimeoutError(f"none of {patterns} seen; last output: {ANSI.sub('', buf)[-600:]!r}")

    def login(self, user: str, password: str, timeout: float = 900) -> None:
        """Log in on the serial console (waits for the getty); leaves a shell open."""
        ready = b"export PS1='$ ' PROMPT='$ ' RPROMPT=''; stty -echo cols 250; echo __NX_\"\"READY__\n"
        deadline = time.time() + timeout
        while True:
            with self._serial() as s:
                s.sendall(b"\n")
                try:
                    out = self._read_until(s, [r"login: *$", r"\$ *$", r"# *$"], 20)
                except TimeoutError:
                    if time.time() > deadline:
                        raise
                    continue
                if not re.search(r"login: *$", out):        # already a shell
                    s.sendall(ready)
                    self._read_until(s, [r"__NX_READY__"], 60)
                    return
                s.sendall(user.encode() + b"\n")
                self._read_until(s, [r"[Pp]assword: *$"], 60)
                s.sendall(password.encode() + b"\n")
                time.sleep(8)
                s.sendall(ready)
                self._read_until(s, [r"__NX_READY__"], 120)
                return

    def sh(self, command: str, timeout: float = 600) -> tuple[int, str]:
        """Run a command in the logged-in serial shell; returns (exit status, output)."""
        tag = f"__NX_{int(time.time() * 1000)}__"
        with self._serial() as s:
            line = f"echo {tag}START; {{ {command} ; }} 2>&1; echo {tag}END $?\n"
            s.sendall(line.encode())
            out = self._read_until(s, [rf"{tag}END \d+"], timeout)
        # The command line itself may be echoed: take the text after the *printed* start tag.
        body = out.rsplit(f"{tag}START\n", 1)[-1]
        m = re.search(rf"{tag}END (\d+)", body)
        text = body[: m.start()] if m else body
        return (int(m.group(1)) if m else -1), text.strip("\n")


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("action", choices=["start", "screenshot", "key", "type", "click", "login", "sh", "stop",
                                       "status"])
    ap.add_argument("args", nargs="*")
    ap.add_argument("--state", type=Path, required=True)
    ap.add_argument("--iso", type=Path)
    ap.add_argument("--disk", type=Path)
    ap.add_argument("--firmware", choices=["uefi", "uefi-sb", "bios"], default="uefi")
    ap.add_argument("--live-kernel", action="store_true")
    ap.add_argument("--disk-bus", choices=["virtio", "sata"], default="virtio")
    ap.add_argument("--nic", default="virtio-net-pci", help="QEMU NIC model, e.g. e1000")
    ap.add_argument("--vars", type=Path, help="UEFI variable store to use (copied from OVMF if missing)")
    ap.add_argument("--double", action="store_true")
    ap.add_argument("--screen", default="1280x800")
    ap.add_argument("--timeout", type=float, default=600)
    a = ap.parse_args(argv)
    vm = VM(a.state)
    if a.action == "start":
        vm.start(a.iso, a.disk, a.firmware, a.live_kernel, vars_file=a.vars, disk_bus=a.disk_bus, nic=a.nic)
        print(f"started pid {vm.pid()}")
    elif a.action == "status":
        print("running" if vm.running() else "stopped")
    elif a.action == "screenshot":
        print(vm.screenshot(Path(a.args[0])))
    elif a.action == "key":
        for combo in a.args:
            vm.key(combo)
    elif a.action == "type":
        vm.type(" ".join(a.args))
    elif a.action == "click":
        w, h = map(int, a.screen.split("x"))
        vm.click(int(a.args[0]), int(a.args[1]), (w, h), a.double)
    elif a.action == "login":
        vm.login(a.args[0], a.args[1], a.timeout)
        print("logged in")
    elif a.action == "sh":
        status, out = vm.sh(" ".join(a.args), a.timeout)
        print(out)
        return status
    elif a.action == "stop":
        vm.stop()
    return 0


if __name__ == "__main__":
    sys.exit(main())
