#!/bin/sh
# Install everything needed to build NEXORIS OS images on a Debian 13 host.
set -eu
[ "$(id -u)" -eq 0 ] || { echo "run as root" >&2; exit 1; }
. /etc/os-release
if [ "${VERSION_CODENAME:-}" != trixie ]; then
    echo "warning: build host is ${PRETTY_NAME:-unknown}; Debian 13 (trixie) is the supported build host" >&2
fi
apt-get update
apt-get install -y --no-install-recommends \
    live-build debootstrap debian-archive-keyring ca-certificates wget xorriso squashfs-tools mtools dosfstools \
    isolinux syslinux-common grub-efi-amd64-bin grub-pc-bin cpio rsync git dpkg-dev \
    python3 python3-yaml python3-jsonschema python3-psutil python3-pytest \
    python3-pyside6.qtcore python3-pyside6.qtgui python3-pyside6.qtwidgets python3-pyside6.qtsvg \
    shellcheck nftables initramfs-tools-core apt-utils librsvg2-bin zstd xz-utils \
    qemu-system-x86 ovmf qemu-utils fdisk mtools
echo "Build dependencies installed. Next: sudo scripts/build/build-iso.sh core"
