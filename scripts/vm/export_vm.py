#!/usr/bin/env python3
"""Export an installed NEXORIS OS disk for VMware and VirtualBox.

  export_vm.py installed.qcow2 --name nexoris-core-1.0 [--out build/dist/vm] [--cpus 4] [--memory 8192]

First generalizes a copy of the disk (the input is not changed), so every
imported VM starts as a new machine:
  - the account(s) created during installation are removed and replaced by the
    documented VM account "nexoris" (password "nexoris"; change it at first
    login) with the same groups and zsh;
  - /etc/machine-id is emptied (systemd creates a new one at first boot),
    hostname becomes nexoris-vm, logs, journal, random seed and DHCP leases
    are removed.

Then produces, from that disk (UEFI, GPT):

  <name>.ova                    OVF 1.0 package: descriptor, SHA-256 manifest, streamOptimized VMDK.
                                Declares EFI firmware (VMware vmw:Config), SATA/AHCI disk and an Intel
                                e1000 NIC on NAT: hardware both VMware Workstation and VirtualBox import.
  <name>.vdi                    VirtualBox native disk.
  <name>-virtualbox.sh          creates the VirtualBox VM from the VDI with VBoxManage (EFI, VMSVGA, NAT).
  SHA256SUMS                    checksums of the above.

The installed system boots only with EFI firmware. Nothing here needs VMware or
VirtualBox; the disk conversions are done with qemu-img.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
import sys
import re
import shutil
import tarfile
import tempfile
import xml.etree.ElementTree as ET
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
NS = {
    "": "http://schemas.dmtf.org/ovf/envelope/1",
    "ovf": "http://schemas.dmtf.org/ovf/envelope/1",
    "rasd": "http://schemas.dmtf.org/wbem/wscim/1/cim-schema/2/CIM_ResourceAllocationSettingData",
    "vssd": "http://schemas.dmtf.org/wbem/wscim/1/cim-schema/2/CIM_VirtualSystemSettingData",
    "vmw": "http://www.vmware.com/schema/ovf",
    "xsi": "http://www.w3.org/2001/XMLSchema-instance",
}
CIM_OS_DEBIAN_64 = "96"          # CIM_OperatingSystem: Debian 64-Bit
VM_USER, VM_PASSWORD, VM_HOSTNAME = "nexoris", "nexoris", "nexoris-vm"
LINUX_TYPES = {"0FC63DAF-8483-4772-8E79-3D69D8477DE4", "4F68BCE3-E8CD-4DB1-96E7-FBCAF984B709"}


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def qemu_img_info(path: Path) -> dict:
    return json.loads(subprocess.run(["qemu-img", "info", "--output=json", str(path)], capture_output=True,
                                     text=True, check=True).stdout)


def item(parent, rasd: dict, required: bool = True):
    el = ET.SubElement(parent, f"{{{NS['ovf']}}}Item")   # Item is an OVF element, not namespace-less
    if not required:
        el.set(f"{{{NS['ovf']}}}required", "false")
    for key in sorted(rasd):                     # rasd elements must be in alphabetical order
        ET.SubElement(el, f"{{{NS['rasd']}}}{key}").text = str(rasd[key])
    return el


def build_ovf(name: str, version: str, vmdk: Path, capacity: int, cpus: int, memory_mb: int) -> bytes:
    for prefix, uri in NS.items():
        if prefix:
            ET.register_namespace(prefix, uri)
    O = f"{{{NS['ovf']}}}"
    env = ET.Element(f"{O}Envelope")
    refs = ET.SubElement(env, f"{O}References")
    ET.SubElement(refs, f"{O}File", {f"{O}href": vmdk.name, f"{O}id": "file1", f"{O}size": str(vmdk.stat().st_size)})

    disks = ET.SubElement(env, f"{O}DiskSection")
    ET.SubElement(disks, f"{O}Info").text = "Virtual disks"
    ET.SubElement(disks, f"{O}Disk", {
        f"{O}capacity": str(capacity), f"{O}capacityAllocationUnits": "byte", f"{O}diskId": "vmdisk1",
        f"{O}fileRef": "file1",
        f"{O}format": "http://www.vmware.com/interfaces/specifications/vmdk.html#streamOptimized"})

    nets = ET.SubElement(env, f"{O}NetworkSection")
    ET.SubElement(nets, f"{O}Info").text = "Logical networks"
    net = ET.SubElement(nets, f"{O}Network", {f"{O}name": "NAT"})
    ET.SubElement(net, f"{O}Description").text = "NAT network (no bridged networking by default)"

    vs = ET.SubElement(env, f"{O}VirtualSystem", {f"{O}id": name})
    ET.SubElement(vs, f"{O}Info").text = "NEXORIS OS virtual machine"
    ET.SubElement(vs, f"{O}Name").text = name

    prod = ET.SubElement(vs, f"{O}ProductSection")
    ET.SubElement(prod, f"{O}Info").text = "Product information"
    ET.SubElement(prod, f"{O}Product").text = "NEXORIS OS"
    ET.SubElement(prod, f"{O}Vendor").text = "NEXORIS OS Project"
    ET.SubElement(prod, f"{O}Version").text = version

    ann = ET.SubElement(vs, f"{O}AnnotationSection")
    ET.SubElement(ann, f"{O}Info").text = "Notes"
    ET.SubElement(ann, f"{O}Annotation").text = (
        "NEXORIS OS — Master the Cyber Domain. Boots with EFI firmware only. "
        f"Login: {VM_USER} / {VM_PASSWORD} — change the password at first login (passwd). "
        "Offensive tools are for authorised testing and isolated labs.")

    osec = ET.SubElement(vs, f"{O}OperatingSystemSection", {f"{O}id": CIM_OS_DEBIAN_64,
                                                            f"{{{NS['vmw']}}}osType": "debian12_64Guest"})
    ET.SubElement(osec, f"{O}Info").text = "Debian 13 based Linux (64-bit)"

    hw = ET.SubElement(vs, f"{O}VirtualHardwareSection")
    ET.SubElement(hw, f"{O}Info").text = "Virtual hardware requirements"
    system = ET.SubElement(hw, f"{O}System")
    V = f"{{{NS['vssd']}}}"
    ET.SubElement(system, f"{V}ElementName").text = "Virtual Hardware Family"
    ET.SubElement(system, f"{V}InstanceID").text = "0"
    ET.SubElement(system, f"{V}VirtualSystemIdentifier").text = name
    ET.SubElement(system, f"{V}VirtualSystemType").text = "vmx-19 virtualbox-2.2"

    item(hw, {"AllocationUnits": "hertz * 10^6", "Description": "Number of virtual CPUs",
              "ElementName": f"{cpus} virtual CPU(s)", "InstanceID": 1, "ResourceType": 3,
              "VirtualQuantity": cpus})
    item(hw, {"AllocationUnits": "byte * 2^20", "Description": "Memory size",
              "ElementName": f"{memory_mb} MB of memory", "InstanceID": 2, "ResourceType": 4,
              "VirtualQuantity": memory_mb})
    item(hw, {"Address": 0, "Description": "SATA controller", "ElementName": "sataController0",
              "InstanceID": 3, "ResourceSubType": "AHCI", "ResourceType": 20})
    item(hw, {"AddressOnParent": 0, "ElementName": "disk0", "HostResource": "ovf:/disk/vmdisk1",
              "InstanceID": 4, "Parent": 3, "ResourceType": 17})
    item(hw, {"AutomaticAllocation": "true", "Connection": "NAT", "Description": "Intel PRO/1000 (e1000) on NAT",
              "ElementName": "ethernet0", "InstanceID": 5, "ResourceSubType": "E1000", "ResourceType": 10})
    item(hw, {"Address": 0, "Description": "USB controller", "ElementName": "usb", "InstanceID": 6,
              "ResourceSubType": "vmware.usb.xhci", "ResourceType": 23}, required=False)
    # VMware reads the firmware type from vmw:Config; VirtualBox users enable EFI (see the VDI script).
    ET.SubElement(hw, f"{{{NS['vmw']}}}Config", {f"{O}required": "false", f"{{{NS['vmw']}}}key": "firmware",
                                                  f"{{{NS['vmw']}}}value": "efi"})
    ET.indent(env, "  ")
    return b'<?xml version="1.0" encoding="UTF-8"?>\n' + ET.tostring(env, encoding="utf-8")


def generalize(raw: Path) -> list[str]:
    """Generalize the installed system on a raw disk image in place; returns what was done."""
    table = json.loads(subprocess.run(["sfdisk", "-J", str(raw)], capture_output=True, text=True,
                                      check=True).stdout)["partitiontable"]
    root_part = max((p for p in table["partitions"] if p.get("type", "").upper() in LINUX_TYPES),
                    key=lambda p: p["size"])
    loop = subprocess.run(["losetup", "-f", "--show", "-o", str(root_part["start"] * 512), "--sizelimit",
                           str(root_part["size"] * 512), str(raw)], capture_output=True, text=True,
                          check=True).stdout.strip()
    mnt = Path(tempfile.mkdtemp(prefix="nexoris-root-"))
    done: list[str] = []
    try:
        subprocess.run(["mount", loop, str(mnt)], check=True)
        try:
            chroot = lambda *cmd, **kw: subprocess.run(["chroot", str(mnt), *cmd], check=True, **kw)  # noqa: E731
            humans = [l.split(":") for l in (mnt / "etc/passwd").read_text().splitlines()
                      if l and 1000 <= int(l.split(":")[2]) < 60000]
            groups: list[str] = []
            for line in (mnt / "etc/group").read_text().splitlines():
                name, _, _, members = line.split(":")
                if any(h[0] in members.split(",") for h in humans):
                    groups.append(name)
            for h in humans:
                chroot("userdel", "--remove", h[0], stderr=subprocess.DEVNULL)
                done.append(f"removed installation account {h[0]}")
            chroot("useradd", "--create-home", "--user-group", "--shell", "/bin/zsh", "--comment", "NEXORIS",
                   "--groups", ",".join(sorted(set(groups) | {"sudo"})), VM_USER)
            # The documented default is weaker than the system's pwquality policy (which
            # rejects it through PAM), so set it pre-hashed; users change it at first login.
            hashed = subprocess.run(["openssl", "passwd", "-6", "-stdin"], input=VM_PASSWORD, text=True,
                                    capture_output=True, check=True).stdout.strip()
            chroot("chpasswd", "--encrypted", input=f"{VM_USER}:{hashed}\n", text=True)
            done.append(f"created VM account {VM_USER} (groups: {', '.join(sorted(set(groups) | {'sudo'}))})")
            (mnt / "etc/hostname").write_text(VM_HOSTNAME + "\n")
            hosts = (mnt / "etc/hosts").read_text()
            (mnt / "etc/hosts").write_text(re.sub(r"^127\.0\.1\.1\s.*$", f"127.0.1.1\t{VM_HOSTNAME}", hosts,
                                                  flags=re.M))
            done.append(f"hostname {VM_HOSTNAME}")
            (mnt / "etc/machine-id").write_text("")
            dbus_id = mnt / "var/lib/dbus/machine-id"
            if dbus_id.exists() and not dbus_id.is_symlink():
                dbus_id.unlink()
            done.append("machine-id emptied (regenerated at first boot)")
            for pattern in ("var/log/journal/*", "var/log/installer", "var/log/installation.log",
                            "var/lib/systemd/random-seed", "var/lib/NetworkManager/*.lease*",
                            "var/lib/NetworkManager/timestamps", "root/.cache", "root/.bash_history",
                            "etc/ssh/ssh_host_*", "var/cache/apt/*.bin", "var/tmp/*", "tmp/*"):
                for path in mnt.glob(pattern):
                    shutil.rmtree(path) if path.is_dir() and not path.is_symlink() else path.unlink()
            done.append("logs, journal, random seed, leases and caches removed")
        finally:
            subprocess.run(["umount", str(mnt)], check=True)
    finally:
        subprocess.run(["losetup", "-d", loop], check=False)
        mnt.rmdir()
    return done


VBOX_SCRIPT = """#!/bin/sh
# Create the NEXORIS OS VirtualBox VM from {vdi} (generated by scripts/vm/export_vm.py).
# EFI firmware is required: the installed system has no BIOS boot loader.
set -eu
VM="${{1:-{name}}}"
DIR=$(cd "$(dirname "$0")" && pwd)
VBoxManage createvm --name "$VM" --ostype Debian_64 --register
VBoxManage modifyvm "$VM" --firmware efi --cpus {cpus} --memory {memory} --vram 128 \\
    --graphicscontroller vmsvga --nic1 nat --nictype1 82540EM --audio-enabled off \\
    --usb-xhci on --clipboard-mode disabled --drag-and-drop disabled
VBoxManage storagectl "$VM" --name SATA --add sata --controller IntelAhci --portcount 1 --bootable on
VBoxManage storageattach "$VM" --storagectl SATA --port 0 --device 0 --type hdd --medium "$DIR/{vdi}"
echo "Created VirtualBox VM '$VM' (EFI, {cpus} vCPU, {memory} MB, NAT). Start it with: VBoxManage startvm \\"$VM\\""
echo "Login: {user} / {password}. Change the password at first login (passwd)."
"""


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("disk", type=Path, help="installed disk (qcow2 or raw)")
    ap.add_argument("--name", required=True, help="e.g. nexoris-core-1.0")
    ap.add_argument("--version", default="1.0")
    ap.add_argument("--out", type=Path, default=REPO / "build/dist/vm")
    ap.add_argument("--cpus", type=int, default=4)
    ap.add_argument("--memory", type=int, default=8192, help="MiB")
    ap.add_argument("--no-generalize", action="store_true", help="export the disk as it is (testing only)")
    a = ap.parse_args(argv)
    a.out.mkdir(parents=True, exist_ok=True)
    capacity = qemu_img_info(a.disk)["virtual-size"]
    source = a.disk
    if not a.no_generalize:
        source = a.out / f"{a.name}.generalize.raw"
        print(f"copying {a.disk} -> {source.name} and generalizing it")
        try:
            subprocess.run(["qemu-img", "convert", "-O", "raw", str(a.disk), str(source)], check=True)
            for step in generalize(source):
                print(f"  {step}")
        except BaseException:
            source.unlink(missing_ok=True)
            raise

    vmdk = a.out / f"{a.name}-disk1.vmdk"
    vdi = a.out / f"{a.name}.vdi"
    print(f"converting {source.name} -> {vmdk.name} (streamOptimized)")
    subprocess.run(["qemu-img", "convert", "-p", "-O", "vmdk", "-o", "subformat=streamOptimized",
                    str(source), str(vmdk)], check=True)
    print(f"converting {source.name} -> {vdi.name}")
    subprocess.run(["qemu-img", "convert", "-p", "-O", "vdi", str(source), str(vdi)], check=True)
    if source != a.disk:
        source.unlink()

    ovf = a.out / f"{a.name}.ovf"
    ovf.write_bytes(build_ovf(a.name, a.version, vmdk, capacity, a.cpus, a.memory))
    mf = a.out / f"{a.name}.mf"
    mf.write_text("".join(f"SHA256({p.name})= {sha256(p)}\n" for p in (ovf, vmdk)))
    ova = a.out / f"{a.name}.ova"
    epoch = int(os.environ.get("SOURCE_DATE_EPOCH", "0")) or None
    with tarfile.open(ova, "w", format=tarfile.USTAR_FORMAT) as tar:   # OVF first, then manifest, then disk
        for p in (ovf, mf, vmdk):
            info = tar.gettarinfo(str(p), arcname=p.name)
            info.uid = info.gid = 0
            info.uname = info.gname = "root"
            info.mode = 0o644
            if epoch:
                info.mtime = epoch
            with open(p, "rb") as f:
                tar.addfile(info, f)
    for p in (ovf, mf, vmdk):
        p.unlink()

    script = a.out / f"{a.name}-virtualbox.sh"
    script.write_text(VBOX_SCRIPT.format(name=a.name, vdi=vdi.name, cpus=a.cpus, memory=a.memory,
                                         user=VM_USER, password=VM_PASSWORD))
    script.chmod(0o755)
    sums = a.out / "SHA256SUMS"
    sums.write_text("".join(f"{sha256(p)}  {p.name}\n" for p in (ova, vdi, script)))
    for p in (ova, vdi, script, sums):
        print(f"wrote {p} ({p.stat().st_size / 2**30:.2f} GiB)" if p.stat().st_size > 2**20 else f"wrote {p}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
