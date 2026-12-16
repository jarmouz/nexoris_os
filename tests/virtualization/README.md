# Virtualization tests

Automated (QEMU, run by `scripts/validation/boot_test.py`):

| ID | Mode | Pass criterion |
|---|---|---|
| V-QEMU-BIOS | SeaBIOS, CD-ROM | ISOLINUX menu rendered; default entry boots (screenshots) |
| V-QEMU-UEFI | OVMF, no Secure Boot | GRUB menu rendered; default entry boots |
| V-QEMU-SB | OVMF, Secure Boot enforced, Microsoft keys | shim → GRUB → signed kernel boots |
| V-QEMU-SERIAL | live kernel, serial console | `graphical.target` reached |

Manual (Phase 9, need the hypervisors):

| ID | Hypervisor | Checks |
|---|---|---|
| V-VMW-1 | VMware Workstation Pro 17, EFI + Secure Boot | live boot, Calamares install, open-vm-tools (resize, clipboard), OVA import |
| V-VBX-1 | VirtualBox 7.1, EFI, VMSVGA | live boot, install, resize; Guest Additions optional step |
| V-VBX-2 | VirtualBox 7.1, BIOS | live boot via ISOLINUX |
