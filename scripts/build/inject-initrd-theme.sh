#!/bin/bash
# Deterministically splice the NEXORIS Plymouth theme into a live initramfs.
#
# live-build's chroot_hacks rebuilds the initrd with `update-initramfs -k all
# -t -u`; in the clean CI container that -t (takeover) run leaves later
# update-initramfs calls unable to re-include the Plymouth theme (proven: a
# no-`-t` rebuild after it still yields theme=0). This script does not rely on
# update-initramfs or its hooks at all: it unpacks the initrd's compressed cpio,
# adds the theme files and plugins, and repacks with the same compression, so
# the result is independent of the build environment.
#
# Usage: inject-initrd-theme.sh <initrd-file> <chroot-root>
set -euo pipefail

IMG="$1"
ROOT="$2"
THEME_REL="usr/share/plymouth/themes/nexoris"
CHECK="$THEME_REL/nexoris.plymouth"

[ -f "$IMG" ] || { echo "inject-initrd-theme: $IMG not found" >&2; exit 1; }
[ -e "$ROOT/$CHECK" ] || { echo "inject-initrd-theme: no theme in chroot, nothing to do" >&2; exit 0; }

if lsinitramfs "$IMG" 2>/dev/null | grep -q "$CHECK"; then
    echo "inject-initrd-theme: theme already present in $(basename "$IMG"), skipping"
    exit 0
fi

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

# 1. Split leading uncompressed cpio archives (microcode "early" segment) from
#    the compressed main segment by parsing newc cpio headers.
SPLIT="$(python3 - "$IMG" <<'PY'
import sys
data = open(sys.argv[1], "rb").read()
def align4(n): return (n + 3) & ~3
p = 0
n = len(data)
while p + 6 <= n and data[p:p+6] == b"070701":
    # newc header is 110 bytes; namesize at field index 11 (offset 94), filesize index 6 (offset 54)
    hdr = data[p:p+110]
    namesize = int(hdr[94:102], 16)
    filesize = int(hdr[54:62], 16)
    name_end = p + 110 + namesize
    name = data[p+110:name_end-1]
    data_start = align4(name_end)
    data_end = align4(data_start + filesize)
    p = data_end
    if name == b"TRAILER!!!":
        # end of this cpio archive; skip zero padding to next archive/segment
        while p < n and data[p] == 0:
            p += 1
# p now points at the first non-cpio byte: start of the compressed main segment
# (or 0 if the whole initrd is a single compressed segment).
print(p)
PY
)"

MAGIC="$(python3 - "$IMG" "$SPLIT" <<'PY'
import sys
data = open(sys.argv[1], "rb").read()
p = int(sys.argv[2])
b = data[p:p+8]
if   b[:4] == b"\x28\xb5\x2f\xfd": print("zstd")
elif b[:2] == b"\x1f\x8b":          print("gzip")
elif b[:3] == b"BZh":               print("bzip2")
elif b[:6] == b"\xfd7zXZ\x00":      print("xz")
elif b[:4] == b"\x02\x21\x4c\x18" or b[:4] == b"\x04\x22\x4d\x18": print("lz4")
elif b[:4] == b"\x89LZO":           print("lzop")
else: print("none")
PY
)"

echo "inject-initrd-theme: $(basename "$IMG") split=$SPLIT main-compression=$MAGIC"

head -c "$SPLIT" "$IMG" > "$WORK/early.bin"
tail -c "+$((SPLIT + 1))" "$IMG" > "$WORK/main.comp"

decompress() {
    case "$MAGIC" in
        zstd)  zstd -dc "$1" ;;
        gzip)  gzip -dc "$1" ;;
        bzip2) bzip2 -dc "$1" ;;
        xz)    xz -dc "$1" ;;
        lz4)   lz4 -dc "$1" ;;
        lzop)  lzop -dc "$1" ;;
        none)  cat "$1" ;;
        *) echo "inject-initrd-theme: unsupported compression $MAGIC" >&2; exit 1 ;;
    esac
}
compress() {
    case "$MAGIC" in
        zstd)  zstd -q -1 -c ;;
        gzip)  gzip -c ;;
        bzip2) bzip2 -c ;;
        xz)    xz --check=crc32 -c ;;
        lz4)   lz4 -l -c ;;
        lzop)  lzop -c ;;
        none)  cat ;;
    esac
}

# 2. Unpack the main cpio, add the theme files + plugins + default symlink.
mkdir -p "$WORK/main"
( cd "$WORK/main" && decompress "$WORK/main.comp" | cpio -idmu --quiet )

install -d "$WORK/main/usr/share/plymouth/themes"
cp -a "$ROOT/$THEME_REL" "$WORK/main/usr/share/plymouth/themes/"
ln -sf "nexoris/nexoris.plymouth" "$WORK/main/usr/share/plymouth/themes/default.plymouth"

# Plugins the theme needs to render at boot (best effort; absence does not fail).
for plug in two-step label; do
    for so in "$ROOT"/usr/lib/*/plymouth/"$plug".so; do
        [ -e "$so" ] || continue
        rel="${so#"$ROOT"/}"
        install -d "$WORK/main/$(dirname "$rel")"
        cp -a "$so" "$WORK/main/$rel"
    done
done

# 3. Repack main as newc cpio, recompress with the original compressor, reassemble.
( cd "$WORK/main" && find . -print0 | sort -z | cpio -o -H newc --quiet --null ) \
    | compress > "$WORK/main.new.comp"

cat "$WORK/early.bin" "$WORK/main.new.comp" > "$WORK/initrd.new"
cp -a "$WORK/initrd.new" "$IMG"

if lsinitramfs "$IMG" 2>/dev/null | grep -q "$CHECK"; then
    echo "inject-initrd-theme: theme injected into $(basename "$IMG") OK"
else
    echo "inject-initrd-theme: FAILED to inject theme into $(basename "$IMG")" >&2
    exit 1
fi
