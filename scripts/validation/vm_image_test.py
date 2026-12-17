#!/usr/bin/env python3
"""Test an exported NEXORIS OS OVA the way VMware Workstation or VirtualBox would use it.

  vm_image_test.py build/dist/vm/nexoris-core-1.0.ova --work DIR [--vdi build/dist/vm/nexoris-core-1.0.vdi]

1. Package: tar member order (OVF, manifest, disk), SHA-256 manifest matches,
   OVF parses and declares EFI firmware, SATA/AHCI, e1000 on NAT, the disk
   capacity matches the VMDK; qemu-img checks the VMDK (and the VDI if given)
   and both hold the same guest data.
2. Boot: the VMDK (behind a throw-away overlay) on a SATA disk with an e1000
   NIC, Secure Boot enforced and no boot entries; logs in with the documented
   VM account and checks the security baseline plus the generalization: new
   machine ID, hostname nexoris-vm, no account left from the installation.

Results: DIR/vm-image-test.json; exit status 1 on any failure.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
import sys
import tarfile
import xml.etree.ElementTree as ET
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from install_test import Run, boot_and_check  # noqa: E402

VM_USER, VM_PASSWORD = "nexoris", "nexoris"
OVF = "{http://schemas.dmtf.org/ovf/envelope/1}"
RASD = "{http://schemas.dmtf.org/wbem/wscim/1/cim-schema/2/CIM_ResourceAllocationSettingData}"
VMW = "{http://www.vmware.com/schema/ovf}"


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def check_package(run: Run, ova: Path, vdi: Path | None) -> Path:
    unpacked = run.work / "ova"
    unpacked.mkdir(parents=True, exist_ok=True)
    with tarfile.open(ova) as tar:
        names = tar.getnames()
        run.check(len(names) == 3 and names[0].endswith(".ovf") and names[1].endswith(".mf")
                  and names[2].endswith(".vmdk"), "OVA members in OVF order: descriptor, manifest, disk", str(names))
        for member in tar.getmembers():
            if "/" in member.name or not member.isfile():
                raise SystemExit(f"unexpected OVA member {member.name!r}")
        tar.extractall(unpacked, filter="data")
    ovf_path, mf_path, vmdk = (unpacked / n for n in names)
    manifest = dict(re.findall(r"^SHA256\((.+)\)= ([0-9a-f]{64})$", mf_path.read_text(), re.M))
    run.check(manifest.get(ovf_path.name) == sha256(ovf_path) and manifest.get(vmdk.name) == sha256(vmdk),
              "manifest SHA-256 matches descriptor and disk")
    root = ET.parse(ovf_path).getroot()
    disk = root.find(f"{OVF}DiskSection/{OVF}Disk")
    info = json.loads(subprocess.run(["qemu-img", "info", "--output=json", str(vmdk)], capture_output=True,
                                     text=True, check=True).stdout)
    run.check(info["format"] == "vmdk" and info.get("format-specific", {}).get("data", {}).get(
        "create-type") == "streamOptimized", "disk is a streamOptimized VMDK")
    run.check(int(disk.get(f"{OVF}capacity")) == info["virtual-size"], "OVF disk capacity matches the VMDK")
    items = root.findall(f".//{OVF}VirtualHardwareSection/{OVF}Item")
    types = {(i.findtext(f"{RASD}ResourceType"), i.findtext(f"{RASD}ResourceSubType")) for i in items}
    run.check(("20", "AHCI") in types, "OVF: SATA (AHCI) controller")
    run.check(("10", "E1000") in types and any(i.findtext(f"{RASD}Connection") == "NAT" for i in items),
              "OVF: e1000 network adapter on NAT")
    fw = root.find(f".//{VMW}Config[@{VMW}key='firmware']")
    run.check(fw is not None and fw.get(f"{VMW}value") == "efi", "OVF: EFI firmware requested")
    run.check(subprocess.run(["qemu-img", "check", str(vmdk)], capture_output=True).returncode == 0,
              "qemu-img check: VMDK consistent")
    if vdi:
        run.check(subprocess.run(["qemu-img", "check", str(vdi)], capture_output=True).returncode == 0,
                  "qemu-img check: VDI consistent")
        same = subprocess.run(["qemu-img", "compare", "-q", str(vmdk), str(vdi)], capture_output=True)
        run.check(same.returncode == 0, "VDI holds the same guest data as the OVA disk", same.stderr.decode()[-200:])
    return vmdk


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("ova", type=Path)
    ap.add_argument("--vdi", type=Path)
    ap.add_argument("--work", type=Path, required=True)
    ap.add_argument("--package-only", action="store_true")
    a = ap.parse_args(argv)
    run = Run(a.work)
    print("== OVA package")
    vmdk = check_package(run, a.ova, a.vdi)
    if not a.package_only:
        print("== boot the OVA disk (SATA, e1000, Secure Boot, no boot entries)")
        overlay = a.work / "ova-boot.qcow2"
        overlay.unlink(missing_ok=True)
        subprocess.run(["qemu-img", "create", "-q", "-f", "qcow2", "-b", str(vmdk.resolve()), "-F", "vmdk",
                        str(overlay)], check=True)
        boot_and_check(run, overlay, VM_USER, VM_PASSWORD, prefix="ova", disk_bus="sata", nic="e1000", extra_checks=[
            ("hostname", r"^nexoris-vm$", "hostname nexoris-vm"),
            ("cat /etc/machine-id", r"^[0-9a-f]{32}$", "machine ID created at first boot"),
            ("awk -F: '$3>=1000 && $3<60000 {print $1}' /etc/passwd", r"^nexoris$",
             "only the documented VM account exists"),
            ("ip -br link | grep -c '^en'", r"^[1-9]", "network interface present (e1000)"),
        ])
    (a.work / "vm-image-test.json").write_text(json.dumps(run.results, indent=2) + "\n")
    print(f"Result: {len(run.results) - run.failed} passed, {run.failed} failed")
    return 1 if run.failed else 0


if __name__ == "__main__":
    sys.exit(main())
