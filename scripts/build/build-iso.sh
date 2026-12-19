#!/bin/bash
# Build a NEXORIS OS ISO with Debian live-build.
#
#   sudo scripts/build/build-iso.sh [core|offensive|professional]
#
# Environment:
#   NEXORIS_VERSION        image version (default 1.0)
#   NEXORIS_MIRROR         Debian mirror (default https://deb.debian.org/debian/)
#   NEXORIS_BUILD_DIR      work directory (default build/work/<profile>)
#   NEXORIS_BUILD_CA       PEM bundle to trust *during the build only* (TLS-intercepting proxies).
#                          It is placed in the build chroot, excluded from the squashfs, and the
#                          validation step fails the build if it leaks into the image.
#   https_proxy            if set together with NEXORIS_BUILD_CA, apt in the chroot uses it.
#
# Requires a Debian 13 (or compatible) host with: live-build debootstrap xorriso squashfs-tools
# mtools dosfstools debian-archive-keyring python3-yaml python3-jsonschema python3-pyside6.qtsvg dpkg-dev.
set -euo pipefail

PROFILE="${1:-core}"
REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
export NEXORIS_PROFILE="$PROFILE"
export NEXORIS_VERSION="${NEXORIS_VERSION:-1.0}"
WORK="${NEXORIS_BUILD_DIR:-$REPO/build/work/$PROFILE}"
OUT="$REPO/build/dist/iso"
CA_DIR="etc/nexoris-build"

log() { printf '\033[38;2;0;212;255m[nexoris-build]\033[0m %s\n' "$*"; }
die() { printf '\033[31m[nexoris-build] ERROR:\033[0m %s\n' "$*" >&2; exit 1; }

[ "$(id -u)" -eq 0 ] || die "live-build must run as root"
case "$PROFILE" in core|offensive|professional) ;; *) die "unknown profile '$PROFILE'" ;; esac
for bin in lb debootstrap xorriso mksquashfs dpkg-deb python3; do
    command -v "$bin" >/dev/null || die "missing build dependency: $bin (run scripts/installation/install-build-deps.sh)"
done

export SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-$(git -C "$REPO" log -1 --format=%ct 2>/dev/null || date +%s)}"
log "profile=$PROFILE version=$NEXORIS_VERSION SOURCE_DATE_EPOCH=$SOURCE_DATE_EPOCH"

# 1. NEXORIS packages
log "building NEXORIS .deb packages"
python3 "$REPO/scripts/packaging/build_debs.py" --out "$REPO/build/dist/debs"

# 2. Fresh live-build tree
log "preparing work directory $WORK"
CACHE="$REPO/build/cache/$PROFILE"   # live-build package/bootstrap cache survives clean rebuilds
mkdir -p "$(dirname "$CACHE")"
if [ -d "$WORK/cache" ] && [ "${NEXORIS_KEEP_CACHE:-1}" = 1 ]; then rm -rf "$CACHE"; mv "$WORK/cache" "$CACHE"; fi
if [ -d "$WORK" ]; then (cd "$WORK" && lb clean --purge >/dev/null 2>&1 || true); fi
rm -rf "$WORK"
mkdir -p "$WORK" "$OUT"
if [ -d "$CACHE" ] && [ "${NEXORIS_KEEP_CACHE:-1}" = 1 ]; then mv "$CACHE" "$WORK/cache"; log "reusing package cache"; fi
cp -a "$REPO/build/live-build/auto" "$REPO/build/live-build/config" "$WORK/"
mkdir -p "$WORK/config/packages.chroot" "$WORK/config/rootfs" "$WORK/config/apt"
cp "$REPO"/build/dist/debs/nexoris-*_all.deb "$WORK/config/packages.chroot/"
python3 "$REPO/scripts/build/gen_tool_lists.py" "$PROFILE" > "$WORK/config/package-lists/80-tools.list.chroot"
log "$(grep -vc '^#' "$WORK/config/package-lists/80-tools.list.chroot") catalog packages for profile $PROFILE"

# 3. Optional build-only CA for TLS-intercepting proxies
USE_CA=0
if [ -n "${NEXORIS_BUILD_CA:-}" ]; then
    [ -r "$NEXORIS_BUILD_CA" ] || die "NEXORIS_BUILD_CA=$NEXORIS_BUILD_CA is not readable"
    USE_CA=1
    {
        echo "// Build-time only: removed from the image by live-build's chroot_apt remove step."
        [ -n "${https_proxy:-}" ] && echo "Acquire::https::Proxy \"${https_proxy}\";"
        echo "Acquire::https::CAInfo \"/$CA_DIR/ca.pem\";"
    } > "$WORK/config/apt/apt.conf"
    printf '%s\n' "$CA_DIR" > "$WORK/config/rootfs/excludes"
fi

cd "$WORK"
lb config 2>&1 | tail -n 3

inject_ca() {
    for root in chroot cache/bootstrap; do
        [ -d "$root" ] || continue
        install -d -m 0755 "$root/$CA_DIR"
        install -m 0644 "$NEXORIS_BUILD_CA" "$root/$CA_DIR/ca.pem"
    done
}

# 4. Staged build so the CA can be injected after debootstrap. Each stage must succeed.
run_stage() {
    local stage="$1" filter="$2"
    log "stage: $stage"
    set +e
    lb "$stage" > "stage-$stage.log" 2>&1
    local rc=$?
    set -e
    cat "stage-$stage.log" >> build.log
    grep -E "$filter" "stage-$stage.log" || true
    [ "$rc" -eq 0 ] || die "lb $stage failed (exit $rc); see $WORK/stage-$stage.log"
}
run_stage bootstrap '^(E:|W:)'
[ "$USE_CA" = 1 ] && inject_ca
run_stage chroot '^E:|NEXORIS|hook:'

# live-build's chroot_hacks ends the chroot stage with `update-initramfs -k all
# -t -u`. In the clean CI container that takeover (-t) rebuild drops the NEXORIS
# Plymouth theme our hook added (reproduced only in CI, not on developer hosts).
# `lb binary` only copies chroot/boot/initrd.img into the ISO, so rebuild the
# chroot initrd once more here WITHOUT -t -- which keeps the theme -- before the
# binary stage runs. This is the authoritative fix; the chroot hook is a belt.
rebuild_chroot_initrd() {
    local pat='themes/nexoris/nexoris.plymouth' i
    [ -e chroot/usr/share/plymouth/themes/nexoris/nexoris.plymouth ] || return 0
    for m in proc sys dev; do mount --rbind "/$m" "chroot/$m" 2>/dev/null || true; done
    chroot chroot plymouth-set-default-theme nexoris >/dev/null 2>&1 || true
    chroot chroot update-initramfs -u -k all 2>&1 | tail -n 3 || true
    for m in dev sys proc; do umount -R "chroot/$m" 2>/dev/null || true; done
    for i in chroot/boot/initrd.img-*; do
        [ -e "$i" ] || continue
        log "post-chroot rebuild $(basename "$i"): theme=$(lsinitramfs "$i" 2>/dev/null | grep -c "$pat" || true)"
    done
}
rebuild_chroot_initrd

run_stage binary '^E:'

ISO="$WORK/nexoris-${PROFILE}-${NEXORIS_VERSION}-amd64.hybrid.iso"
[ -f "$ISO" ] || die "ISO was not produced; see $WORK/build.log"

# 4b. Diagnostic: trace the NEXORIS Plymouth theme from the chroot initrd into the
# ISO's live initrd, so a validation failure here is debuggable from the build log.
pat='themes/nexoris/nexoris.plymouth'
for i in "$WORK"/chroot/boot/initrd.img-*; do
    [ -e "$i" ] || continue
    log "chroot $(basename "$i"): theme=$(lsinitramfs "$i" 2>/dev/null | grep -c "$pat" || true)"
done
for i in "$WORK"/binary/live/initrd.img*; do
    [ -e "$i" ] || continue
    log "binary/live/$(basename "$i"): theme=$(lsinitramfs "$i" 2>/dev/null | grep -c "$pat" || true)"
done
xorriso -osirrox on -indev "$ISO" -extract /live/initrd.img "$WORK/iso-initrd.img" >/dev/null 2>&1 || true
if [ -s "$WORK/iso-initrd.img" ]; then
    log "ISO /live/initrd.img: size=$(du -h "$WORK/iso-initrd.img" | cut -f1) theme=$(lsinitramfs "$WORK/iso-initrd.img" 2>/dev/null | grep -c "$pat" || true)"
else
    log "ISO /live/initrd.img: extraction produced no file"
fi

# 5. Validate and publish
log "validating $ISO"
"$REPO/scripts/validation/validate-iso.sh" "$ISO"
mv "$ISO" "$OUT/"
cp "$WORK"/chroot.packages.live "$OUT/nexoris-${PROFILE}-${NEXORIS_VERSION}.packages" 2>/dev/null || true
(cd "$OUT" && sha256sum "$(basename "$ISO")" > "$(basename "$ISO").sha256")
log "done: $OUT/$(basename "$ISO")"
