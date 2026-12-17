# Virtualization tests

Automated (QEMU, run by `scripts/validation/boot_test.py`):

| ID | Mode | Pass criterion |
|---|---|---|
| V-QEMU-BIOS | SeaBIOS, CD-ROM | ISOLINUX menu rendered; default entry boots (screenshots) |
| V-QEMU-UEFI | OVMF, no Secure Boot | GRUB menu rendered; default entry boots |
| V-QEMU-SB | OVMF, Secure Boot enforced, Microsoft keys | shim → GRUB → signed kernel boots |
| V-QEMU-SERIAL | live kernel, serial console | `graphical.target` reached |

Installation and VM images (QEMU, `scripts/validation/install_test.py` and `vm_image_test.py`):

| ID | Mode | Pass criterion |
|---|---|---|
| V-INSTALL | live ISO (UEFI), installer driven by keyboard/mouse | every Calamares job succeeds; reserved account names refused |
| V-DISK | installed disk, offline | `inspect_installed_disk.py`: partitions, accounts, packages, services, GRUB, ESP (shim fallback) |
| V-INSTALLED-SB | installed disk, Secure Boot, empty NVRAM | boots through the shim fallback; AppArmor, nftables, auditd, zsh, swap, no listeners, no failed units |
| V-OVA-PKG | OVA | member order, SHA-256 manifest, OVF hardware (EFI, AHCI, e1000/NAT), VMDK/VDI consistent and identical |
| V-OVA-SB | OVA disk on SATA + e1000, Secure Boot, empty NVRAM | as V-INSTALLED-SB, plus new machine ID, hostname `nexoris-vm`, only the documented account |

`tests/virtualization/test_export_vm.py` (pytest) checks the OVF descriptor structure.

Manual (Phase 9, need the hypervisors):

| ID | Hypervisor | Checks |
|---|---|---|
| V-VMW-1 | VMware Workstation Pro 17, EFI + Secure Boot | live boot, Calamares install, open-vm-tools (resize, clipboard), OVA import |
| V-VBX-1 | VirtualBox 7.1, EFI, VMSVGA | live boot, install, resize; Guest Additions optional step |
| V-VBX-2 | VirtualBox 7.1, BIOS | live boot via ISOLINUX |
