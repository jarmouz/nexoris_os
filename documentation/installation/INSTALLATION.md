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

Start **Install NEXORIS OS** (Calamares) from the live desktop. Recommended choices:

* **Erase disk** with **Encrypt system** (LUKS2) on laptops.
* A **strong password** (at least 12 characters, three character classes; this is enforced).
* The account you create is the daily, non-root user and an administrator through `sudo`.

After installation:

```sh
sudo apt update && sudo apt full-upgrade
nexoris-control-center            # or from the application menu
```

## 6. Virtual machines

| | VMware Workstation Pro | VirtualBox 7 |
|---|---|---|
| Firmware | UEFI (Secure Boot optional) | EFI (Enable EFI) |
| CPU / RAM / disk | 4 vCPU, 8 GB, 80 GB | 4 vCPU, 8 GB, 80 GB VDI |
| Display | default (vmwgfx) | **VMSVGA**, 128 MB |
| Network | NAT (+ host-only for labs) | NAT (+ host-only for labs) |
| Guest tools | open-vm-tools (preinstalled) | in-kernel drivers preinstalled; for clipboard, install Guest Additions (Devices → Insert Guest Additions CD) and `sudo sh /media/cdrom/VBoxLinuxAdditions.run` |

Avoid bridged networking for lab work: it puts vulnerable lab services on your real network.
