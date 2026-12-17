#!/bin/bash
# Static validation of a NEXORIS OS ISO (no VM needed).
#
#   scripts/validation/validate-iso.sh path/to/nexoris-*.iso
#
# Checks: BIOS and UEFI El Torito boot records, hybrid MBR, signed shim in the EFI image,
# squashfs presence, NEXORIS identity/components inside the root filesystem, absence of
# build-only artefacts (proxy CA, build apt.conf, openssh-server), and records SHA-256.
# Exit status: 0 if every check passed, 1 otherwise.
set -uo pipefail

ISO="${1:?usage: validate-iso.sh ISO}"
[ -f "$ISO" ] || { echo "no such file: $ISO" >&2; exit 2; }
for bin in xorriso unsquashfs mtype lsinitramfs; do
    command -v "$bin" >/dev/null || { echo "missing tool: $bin (xorriso, squashfs-tools, mtools)" >&2; exit 2; }
done

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
PASS=0; FAIL=0
ok()   { printf '  \033[32mPASS\033[0m %s\n' "$*"; PASS=$((PASS+1)); }
bad()  { printf '  \033[31mFAIL\033[0m %s\n' "$*"; FAIL=$((FAIL+1)); }
check() { local desc="$1"; shift; if "$@" >/dev/null 2>&1; then ok "$desc"; else bad "$desc"; fi; }

echo "Validating $(basename "$ISO") ($(du -h "$ISO" | cut -f1))"

xorriso -indev "$ISO" -report_el_torito plain 2>/dev/null > "$TMP/eltorito.txt"
xorriso -indev "$ISO" -report_system_area plain 2>/dev/null > "$TMP/sysarea.txt"
check "El Torito BIOS boot entry present"  grep -Eq 'El Torito boot img *: *1 *BIOS' "$TMP/eltorito.txt"
check "El Torito UEFI boot entry present"  grep -Eq 'El Torito boot img *: *[0-9]+ *UEFI' "$TMP/eltorito.txt"
check "Hybrid MBR partition table (USB boot)" grep -Eq 'MBR partition' "$TMP/sysarea.txt"

xorriso -osirrox on -indev "$ISO" -extract /boot/grub/efi.img "$TMP/efi.img" >/dev/null 2>&1
if [ -f "$TMP/efi.img" ]; then
    check "EFI image contains /EFI/boot/bootx64.efi" mtype -i "$TMP/efi.img" ::/EFI/boot/bootx64.efi
    mcopy -i "$TMP/efi.img" ::/EFI/boot/bootx64.efi "$TMP/bootx64.efi" 2>/dev/null
    # Debian's shim is signed by Microsoft's third-party UEFI CA; the string is in the signature blob.
    check "bootx64.efi is a signed shim (Secure Boot)" grep -aq 'Microsoft Corporation UEFI CA' "$TMP/bootx64.efi"
else
    bad "EFI image /boot/grub/efi.img present"
fi

xorriso -osirrox on -indev "$ISO" -extract /boot/grub/live-theme/theme.txt "$TMP/theme.txt" \
    -extract /isolinux/stdmenu.cfg "$TMP/stdmenu.cfg" -extract /boot/grub/splash.png "$TMP/splash.png" >/dev/null 2>&1
check "GRUB menu uses the NEXORIS theme and splash" \
    bash -c "grep -q '#00D4FF' '$TMP/theme.txt' && head -c 8 '$TMP/splash.png' | grep -q PNG"
check "ISOLINUX menu uses the NEXORIS colours" grep -q 'ff00d4ff' "$TMP/stdmenu.cfg"
xorriso -osirrox on -indev "$ISO" -extract /boot/grub/grub.cfg "$TMP/grub.cfg" \
    -extract /isolinux/live.cfg "$TMP/live.cfg" -extract /live/initrd.img "$TMP/initrd.img" >/dev/null 2>&1
check "boot menu entries are labelled NEXORIS OS Live" \
    bash -c "grep -q 'NEXORIS OS Live' '$TMP/grub.cfg' && grep -q 'NEXORIS OS Live' '$TMP/live.cfg' && ! grep -q 'Live system' '$TMP/grub.cfg'"
check "live initrd carries the NEXORIS Plymouth theme" \
    bash -c "lsinitramfs '$TMP/initrd.img' 2>/dev/null | grep -q 'usr/share/plymouth/themes/nexoris/nexoris.plymouth'"

# Offline installation: Debian's Calamares helper apt-installs grub-efi/grub-pc into the
# target from the medium (deb file:/run/live/medium trixie main).
xorriso -indev "$ISO" -find /pool -type f -name '*.deb' 2>/dev/null | sed "s/'//g" > "$TMP/pool.txt" || true
check "ISO package pool has an apt index (dists/trixie/Release)" \
    bash -c "xorriso -indev '$ISO' -ls /dists/trixie/Release 2>/dev/null | grep -q Release"
check "ISO pool provides grub-efi-amd64 (offline UEFI install)" grep -q '/grub-efi-amd64_' "$TMP/pool.txt"
check "ISO pool provides grub-pc (offline BIOS install)" grep -q '/grub-pc_' "$TMP/pool.txt"

xorriso -osirrox on -indev "$ISO" -extract /live/filesystem.squashfs "$TMP/fs.squashfs" >/dev/null 2>&1
if [ ! -f "$TMP/fs.squashfs" ]; then
    bad "live/filesystem.squashfs present"
else
    ok "live/filesystem.squashfs present ($(du -h "$TMP/fs.squashfs" | cut -f1))"
    unsquashfs -lls "$TMP/fs.squashfs" 2>/dev/null | awk '{print $NF}' | sed 's|^squashfs-root||' > "$TMP/files.txt"
    has()  { grep -qx "$1" "$TMP/files.txt"; }
    lacks() { ! grep -q "$1" "$TMP/files.txt"; }
    check "kernel present in rootfs"                  grep -q '^/boot/vmlinuz-' "$TMP/files.txt"
    check "NEXORIS Control Center installed"          has /usr/bin/nexoris-control-center
    check "privileged helper installed"               has /usr/libexec/nexoris/nexoris-helper
    check "polkit policy installed"                   has /usr/share/polkit-1/actions/org.nexoris.helper.policy
    check "tool catalog installed"                    has /usr/share/nexoris/catalog/redteam.yaml
    check "NEXORIS firewall ruleset installed"        has /etc/nexoris/nftables.nft
    check "Calamares installer present"               has /usr/bin/calamares
    check "NEXORIS installer configuration present"   has /usr/share/nexoris/installer/settings.conf
    check "NEXORIS installer launcher present"        has /usr/share/applications/org.nexoris.Installer.desktop
    check "Debian installer launcher hidden"          lacks '^/usr/share/applications/calamares-install-debian.desktop$'
    check "build CA absent from image"                lacks '^/etc/nexoris-build'
    check "openssh-server not preinstalled"           lacks '^/usr/sbin/sshd$'

    unsquashfs -d "$TMP/root" "$TMP/fs.squashfs" /usr/lib/os-release /etc/os-release /etc/apt/apt.conf /etc/issue /etc/xdg/kdeglobals \
        /usr/libexec/nexoris/nexoris-helper /var/lib/dpkg/status >/dev/null 2>&1
    check "os-release identifies NEXORIS (ID=nexoris, ID_LIKE=debian)" \
        bash -c "grep -q '^ID=nexoris' '$TMP/root/usr/lib/os-release' && grep -q '^ID_LIKE=debian' '$TMP/root/usr/lib/os-release'"
    check "/etc/os-release identifies NEXORIS (read first by desktop tools)" grep -q '^ID=nexoris' "$TMP/root/etc/os-release"
    check "Plasma global theme is NEXORIS" grep -q '^LookAndFeelPackage=org.nexoris.desktop' "$TMP/root/etc/xdg/kdeglobals"
    check "NEXORIS look-and-feel package installed" has /usr/share/plasma/look-and-feel/org.nexoris.desktop/contents/defaults
    check "console banner (/etc/issue) says NEXORIS OS" grep -q '^NEXORIS OS' "$TMP/root/etc/issue"
    check "no build proxy in /etc/apt/apt.conf" bash -c "! grep -qi 'proxy\|CAInfo' '$TMP/root/etc/apt/apt.conf' 2>/dev/null"
    check "helper is mode 0755"  bash -c "[ \"\$(unsquashfs -lls '$TMP/fs.squashfs' usr/libexec/nexoris/nexoris-helper | awk '/nexoris-helper/{print \$1}')\" = '-rwxr-xr-x' ]"
    check "helper owned by root" bash -c "unsquashfs -lls '$TMP/fs.squashfs' usr/libexec/nexoris/nexoris-helper | grep nexoris-helper | grep -q ' root/root '"
    if [ -f "$TMP/root/var/lib/dpkg/status" ]; then
        n=$(grep -c '^Status: install ok installed' "$TMP/root/var/lib/dpkg/status")
        ok "$n packages installed in the image"
        broken=$(grep -c '^Status: .* \(half-configured\|half-installed\|unpacked\)' "$TMP/root/var/lib/dpkg/status" || true)
        if [ "${broken:-0}" -eq 0 ]; then ok "no half-installed packages"; else bad "$broken half-installed packages"; fi
    fi
fi

SUM="$(sha256sum "$ISO" | cut -d' ' -f1)"
echo "  sha256 $SUM"
echo "Result: $PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ]
