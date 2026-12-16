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
for bin in xorriso unsquashfs mtype; do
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
    check "build CA absent from image"                lacks '^/etc/nexoris-build'
    check "openssh-server not preinstalled"           lacks '^/usr/sbin/sshd$'

    unsquashfs -d "$TMP/root" "$TMP/fs.squashfs" /usr/lib/os-release /etc/apt/apt.conf \
        /usr/libexec/nexoris/nexoris-helper /var/lib/dpkg/status >/dev/null 2>&1
    check "os-release identifies NEXORIS (ID=nexoris, ID_LIKE=debian)" \
        bash -c "grep -q '^ID=nexoris' '$TMP/root/usr/lib/os-release' && grep -q '^ID_LIKE=debian' '$TMP/root/usr/lib/os-release'"
    check "no build proxy in /etc/apt/apt.conf" bash -c "! grep -qi 'proxy\|CAInfo' '$TMP/root/etc/apt/apt.conf' 2>/dev/null"
    check "helper is mode 0755"  bash -c "[ \"\$(unsquashfs -lls '$TMP/fs.squashfs' usr/libexec/nexoris/nexoris-helper | awk '/nexoris-helper/{print \$1}')\" = '-rwxr-xr-x' ]"
    check "helper owned by root" bash -c "unsquashfs -lls '$TMP/fs.squashfs' usr/libexec/nexoris/nexoris-helper | grep nexoris-helper | grep -q ' root/root '"
    if [ -f "$TMP/root/var/lib/dpkg/status" ]; then
        n=$(grep -c '^Status: install ok installed' "$TMP/root/var/lib/dpkg/status")
        ok "$n packages installed in the image"
        broken=$(grep -c '^Status: .* \(half-configured\|half-installed\|unpacked\)' "$TMP/root/var/lib/dpkg/status" || true)
        [ "${broken:-0}" -eq 0 ] && ok "no half-installed packages" || bad "$broken half-installed packages"
    fi
fi

SUM="$(sha256sum "$ISO" | cut -d' ' -f1)"
echo "  sha256 $SUM"
echo "Result: $PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ]
