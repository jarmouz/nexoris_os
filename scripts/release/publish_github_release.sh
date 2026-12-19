#!/usr/bin/env bash
# Publish the NEXORIS OS ISOs as a GitHub release.
#
# GitHub limits a release asset to 2 GiB, so each ISO larger than that is split
# into <2 GiB parts; this script writes SHA256SUMS + REASSEMBLE.txt and uploads
# the parts (or whole ISOs, when small enough) with the GitHub CLI.
#
# Run it where release creation is permitted and `gh` is authenticated for the
# repo (a normal `gh auth login`, or a CI job). A Claude Code cloud session
# cannot create releases — GitHub refuses with "not permitted for this session
# type" — so this step is left to you.
#
# Usage:
#   gh auth login
#   scripts/release/publish_github_release.sh \
#       --iso-dir build/dist/iso --tag v1.0 --repo jarmouz/nexoris_os
#
set -euo pipefail

ISO_DIR="build/dist/iso"
TAG="v1.0"
REPO="jarmouz/nexoris_os"
TITLE="NEXORIS OS 1.0"
LIMIT=$((1900*1024*1024))   # split threshold, < 2 GiB

while [ $# -gt 0 ]; do
  case "$1" in
    --iso-dir) ISO_DIR="$2"; shift 2;;
    --tag)     TAG="$2"; shift 2;;
    --repo)    REPO="$2"; shift 2;;
    --title)   TITLE="$2"; shift 2;;
    *) echo "unknown argument: $1" >&2; exit 2;;
  esac
done

command -v gh >/dev/null || { echo "gh (GitHub CLI) is required and must be authenticated." >&2; exit 2; }
gh auth status >/dev/null 2>&1 || { echo "Run 'gh auth login' first." >&2; exit 2; }
[ -d "$ISO_DIR" ] || { echo "no such directory: $ISO_DIR" >&2; exit 2; }

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
ASSETS=()

shopt -s nullglob
ISOS=("$ISO_DIR"/nexoris-*-amd64.hybrid.iso)
[ ${#ISOS[@]} -gt 0 ] || { echo "no nexoris-*.iso in $ISO_DIR" >&2; exit 2; }

: > "$WORK/SHA256SUMS"
for iso in "${ISOS[@]}"; do
  name="$(basename "$iso")"
  echo ">> $name"
  ( cd "$ISO_DIR" && sha256sum "$name" ) >> "$WORK/SHA256SUMS"
  size=$(stat -c%s "$iso")
  if [ "$size" -gt $((2*1024*1024*1024)) ]; then
    echo "   splitting ($size bytes > 2 GiB)"
    split -b "$LIMIT" "$iso" "$WORK/$name.part-"
    for p in "$WORK/$name".part-*; do ASSETS+=("$p"); done
  else
    ASSETS+=("$iso")
  fi
done

cat > "$WORK/REASSEMBLE.txt" <<'EOF'
NEXORIS OS — reassembling split ISO parts
=========================================
An ISO larger than 2 GiB is uploaded as <iso>.part-aa, <iso>.part-ab, ...
Rejoin the parts of one edition in order, then verify:

  cat nexoris-core-1.0-amd64.hybrid.iso.part-* > nexoris-core-1.0-amd64.hybrid.iso
  sha256sum -c SHA256SUMS      # must print "OK" for each ISO

Repeat for the offensive and professional editions.
EOF

NOTES="$WORK/notes.md"
cat > "$NOTES" <<EOF
## $TITLE — Master the Cyber Domain.

A Debian 13 based cybersecurity distribution (Core / Offensive / Professional editions).

**Downloading:** ISOs over 2 GiB are uploaded in parts (\`*.part-aa\`, \`*.part-ab\`, …).
Download every part of an edition, rejoin with \`cat\`, then \`sha256sum -c SHA256SUMS\`.
See \`REASSEMBLE.txt\`.

**Status — pre-release:** tested under QEMU emulation only; not yet on real hardware,
VMware or VirtualBox. See \`KNOWN-ISSUES.md\`. VM/live login \`nexoris\`/\`nexoris\` —
change it at first login. Hybrid BIOS+UEFI, amd64.
EOF

echo ">> creating release $TAG on $REPO (prerelease) and uploading ${#ASSETS[@]} assets"
gh release create "$TAG" -R "$REPO" --title "$TITLE" --notes-file "$NOTES" --prerelease \
   "${ASSETS[@]}" "$WORK/SHA256SUMS" "$WORK/REASSEMBLE.txt"

echo "done: https://github.com/$REPO/releases/tag/$TAG"
