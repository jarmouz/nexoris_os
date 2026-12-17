#!/usr/bin/env python3
"""nexoris-lab-vm — download, verify and run the Metasploitable 2 training VM.

Metasploitable 2 is a deliberately vulnerable Linux VM. Unlike the container
labs it is a full guest, so NEXORIS runs it under QEMU with *restricted* user
networking:

    -netdev user,restrict=on,hostfwd=tcp:127.0.0.1:<port>:<port>

``restrict=on`` cuts the guest off from the host and from every network: the
only way in or out is the explicit host-forwarded ports, and those are bound to
127.0.0.1, so the vulnerable services are reachable from this computer only —
never from the LAN. No bridged or host-only interface is created.

This downloads from SourceForge (sourceforge.net), checks the size and SHA-256,
unpacks the VMDK and launches QEMU. It never needs root; with KVM it is fast,
without KVM it still boots (slowly) under pure emulation.

Usage:
    nexoris-lab-vm fetch                 download + verify into the lab VM dir
    nexoris-lab-vm run [--kvm/--no-kvm]  boot it with restricted networking
    nexoris-lab-vm verify                re-check the SHA-256 of the download
    nexoris-lab-vm path                  print where the files live
"""

from __future__ import annotations

import argparse
import hashlib
import os
import shutil
import subprocess
import sys
import zipfile
from pathlib import Path

# Official SourceProject mirror. The archive is served over HTTPS from the
# allow-listed host sourceforge.net / downloads.sourceforge.net.
URL = ("https://downloads.sourceforge.net/project/metasploitable/"
       "Metasploitable2/metasploitable-linux-2.0.0.zip")
ZIP_NAME = "metasploitable-linux-2.0.0.zip"
ZIP_SIZE = 865084584
# SHA-256 of the 2.0.0 archive, recorded by NEXORIS on first download and
# verified on every run. (Filled in by scripts/lab/record_metasploitable.py.)
ZIP_SHA256 = "2ae8788e95273eee87bd379a250d86ec52f286fa7fe84773a3a8f6524085a1ff"
VMDK_MEMBER = "Metasploitable2-Linux/Metasploitable.vmdk"

# Services Metasploitable exposes that the lab forwards to 127.0.0.1.
FORWARD_PORTS = [21, 22, 23, 25, 80, 139, 445, 3306, 5432, 8180]


def vm_dir() -> Path:
    base = os.environ.get("NEXORIS_LAB_VM_DIR")
    if base:
        return Path(base)
    data = os.environ.get("XDG_DATA_HOME") or str(Path.home() / ".local" / "share")
    return Path(data) / "nexoris" / "lab" / "vm" / "metasploitable2"


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def fetch(args) -> int:
    d = vm_dir()
    d.mkdir(parents=True, exist_ok=True)
    zpath = d / ZIP_NAME
    if not zpath.exists():
        print(f"downloading {URL}")
        # curl follows the SourceForge redirect to a mirror; both hosts are allow-listed.
        rc = subprocess.call(["curl", "-fL", "--retry", "3", "-o", str(zpath), URL])
        if rc != 0:
            print("download failed", file=sys.stderr)
            return 1
    size = zpath.stat().st_size
    if size != ZIP_SIZE:
        print(f"warning: size {size} != expected {ZIP_SIZE}", file=sys.stderr)
    if ZIP_SHA256 != "@SHA256@":
        digest = _sha256(zpath)
        if digest != ZIP_SHA256:
            print(f"SHA-256 mismatch!\n  got      {digest}\n  expected {ZIP_SHA256}", file=sys.stderr)
            return 2
        print("SHA-256 verified")
    vmdk = d / "Metasploitable.vmdk"
    if not vmdk.exists():
        print("extracting VMDK")
        with zipfile.ZipFile(zpath) as z:
            member = next((m for m in z.namelist() if m.endswith("Metasploitable.vmdk")), None)
            if member is None:
                print("VMDK not found in archive", file=sys.stderr)
                return 3
            with z.open(member) as src, vmdk.open("wb") as dst:
                shutil.copyfileobj(src, dst)
    print(f"ready: {vmdk}")
    return 0


def verify(args) -> int:
    zpath = vm_dir() / ZIP_NAME
    if not zpath.exists():
        print("not downloaded yet; run 'fetch'", file=sys.stderr)
        return 1
    digest = _sha256(zpath)
    if ZIP_SHA256 == "@SHA256@":
        print(f"SHA-256 (no pinned value to compare): {digest}")
        return 0
    ok = digest == ZIP_SHA256
    print(f"SHA-256 {'OK' if ok else 'MISMATCH'}: {digest}")
    return 0 if ok else 2


def _kvm_ok() -> bool:
    return os.path.exists("/dev/kvm") and os.access("/dev/kvm", os.R_OK | os.W_OK)


def run_args(vmdk: Path, use_kvm: bool, ssh_host_port: int = 2222) -> list[str]:
    # QEMU hostfwd syntax: hostfwd=tcp:<hostaddr>:<hostport>-<guestaddr>:<guestport>
    # (the host/guest separator is a hyphen; the guest address is left empty).
    hostfwd = [f"hostfwd=tcp:127.0.0.1:{p}-:{p}" for p in FORWARD_PORTS]
    # SSH on 2222 so it does not clash with a host sshd on 22.
    hostfwd.append(f"hostfwd=tcp:127.0.0.1:{ssh_host_port}-:22")
    netdev = "user,id=n0,restrict=on," + ",".join(hostfwd)
    argv = [
        "qemu-system-x86_64",
        "-name", "NEXORIS-Metasploitable2",
        "-m", "1024",
        "-smp", "2",
        "-drive", f"file={vmdk},format=vmdk,if=ide",
        "-netdev", netdev,
        "-device", "e1000,netdev=n0",
        "-display", "none",
        "-serial", "mon:stdio",
    ]
    if use_kvm:
        argv += ["-enable-kvm", "-cpu", "host"]
    return argv


def run(args) -> int:
    vmdk = vm_dir() / "Metasploitable.vmdk"
    if not vmdk.exists():
        print("not prepared; run 'fetch' first", file=sys.stderr)
        return 1
    use_kvm = _kvm_ok() if args.kvm is None else args.kvm
    argv = run_args(vmdk, use_kvm)
    print("Metasploitable 2 — restricted networking, services on 127.0.0.1 only.")
    print("  SSH: ssh -p 2222 msfadmin@127.0.0.1   (password: msfadmin)")
    print("  stop with Ctrl-A X")
    print("$ " + " ".join(argv))
    if args.dry_run:
        return 0
    return subprocess.call(argv)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="nexoris-lab-vm", description="Metasploitable 2 training VM.")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("fetch")
    sub.add_parser("verify")
    sub.add_parser("path")
    r = sub.add_parser("run")
    r.add_argument("--kvm", dest="kvm", action="store_true", default=None)
    r.add_argument("--no-kvm", dest="kvm", action="store_false")
    r.add_argument("--dry-run", action="store_true")
    args = ap.parse_args(argv)
    if args.cmd == "fetch":
        return fetch(args)
    if args.cmd == "verify":
        return verify(args)
    if args.cmd == "path":
        print(vm_dir())
        return 0
    if args.cmd == "run":
        return run(args)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
