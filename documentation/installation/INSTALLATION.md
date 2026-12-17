# Installing NEXORIS OS

## 1. Verify the download

```sh
sha256sum -c nexoris-core-1.0-amd64.hybrid.iso.sha256
```

Release builds (Phase 9) also ship a signed `SHA256SUMS`; verify it with the NEXORIS release key first.

## 2. Write a USB stick

The ISO is hybrid, so write it to the whole device (not a partition). **This erases the stick.**

```sh
lsblk                                   # identify the stick, e.g. /dev/sdX
sudo dd if=nexoris-core-1.0-amd64.hybrid.iso of=/dev/sdX bs=4M conv=fsync status=progress
```

On Windows or macOS, use a raw image writer such as balenaEtcher or Rufus in DD mode.

## 3. Live session

Boot from the stick (UEFI with Secure Boot works; legacy BIOS works). The live user is `nexoris`,
password `live`. It exists only in the live session. Nothing is written to the disk unless you install.

## 4. Persistent live USB (optional)

live-boot keeps changes on a partition labelled `persistence`:

```sh
# after writing the ISO to /dev/sdX, create a partition in the free space behind it
sudo fdisk /dev/sdX            # n → p → (defaults) → w
sudo mkfs.ext4 -L persistence /dev/sdX3          # use the new partition number
sudo mount /dev/sdX3 /mnt && echo "/ union" | sudo tee /mnt/persistence.conf && sudo umount /mnt
```

Boot with the kernel option `persistence` (press `e` in GRUB, or Tab in ISOLINUX, and append it).
For encrypted persistence, create a LUKS container labelled `persistence` and add `persistence-encryption=luks`.

## 5. Install to disk

Double-click **Install NEXORIS OS** on the live desktop (or start it from the application menu).
The NEXORIS installer is Calamares with its own configuration (`/usr/share/nexoris/installer`);
it asks no password in the live session.

| Page | What NEXORIS sets or enforces |
|---|---|
| Welcome | at least 25 GiB of disk and 3.5 GiB of RAM (40 GB / 4 GB recommended minimum) |
| Partitions | **Erase disk** is preselected: GPT, 512 MiB EFI system partition, root partition named `nexoris` (ext4 by default; btrfs and xfs offered), swap partition sized from RAM. Tick **Encrypt system** for full-disk encryption (LUKS1, so GRUB can unlock `/boot`). Manual partitioning is available. |
| Users | your daily, non-root account: administrator through `sudo`, login shell zsh. Names of Debian system accounts (`root`, `operator`, `sudo`, `adm`, …) are refused. Passwords need 12+ characters and three character classes. No root password is set (root stays locked); automatic login is off. |
| Summary | everything that will happen, including which disk is erased; a confirmation dialog follows. |

The installer then copies the system (about 9 GiB), configures it, installs GRUB through **shim** so
Secure Boot keeps working, also as the removable-media loader `EFI/BOOT/BOOTX64.EFI` (used when the
firmware has no boot entry, e.g. after moving the disk), and removes the live-only packages
(live-boot, the installer). Remove the medium and reboot when it finishes.

After installation:

```sh
sudo apt update && sudo apt full-upgrade
nexoris-control-center            # or from the application menu
```

## 6. Virtual machines

### Ready-made images

`scripts/vm/export_vm.py` turns an installed disk into:

* `nexoris-core-1.0.ova`: OVF 1.0 with a streamOptimized VMDK, for VMware Workstation (File → Open) and
  VirtualBox (File → Import Appliance);
* `nexoris-core-1.0.vdi` + `nexoris-core-1.0-virtualbox.sh`: native VirtualBox disk and a script that
  creates the VM with `VBoxManage` (EFI, VMSVGA, NAT).

The images are generalized: a new machine ID is created at first boot, and the account is
**`nexoris` / `nexoris`**. Change that password immediately (`passwd`); it is published.
They boot with EFI firmware only (VMware: the OVA requests EFI; VirtualBox: the import keeps EFI
when the OVF asks for it, otherwise tick *Enable EFI*). Secure Boot may be on or off.

### Installing into a VM yourself

| | VMware Workstation Pro | VirtualBox 7 |
|---|---|---|
| Firmware | UEFI (Secure Boot optional) | EFI (Enable EFI) |
| CPU / RAM / disk | 4 vCPU, 8 GB, 80 GB | 4 vCPU, 8 GB, 80 GB VDI |
| Display | default (vmwgfx) | **VMSVGA**, 128 MB |
| Network | NAT (+ host-only for labs) | NAT (+ host-only for labs) |
| Guest tools | open-vm-tools (preinstalled) | in-kernel drivers preinstalled; for clipboard, install Guest Additions (Devices → Insert Guest Additions CD) and `sudo sh /media/cdrom/VBoxLinuxAdditions.run` |

Avoid bridged networking for lab work: it puts vulnerable lab services on your real network.
