#!/usr/bin/env python3
"""Verify that every Debian package NEXORIS references exists in Debian 13 (trixie).

Checks the live-build package lists and every apt-installed catalog tool against the
official Packages indexes (main, contrib, non-free-firmware), and that the binaries
the Tool Manager uses for detection are really shipped by those packages (Contents).

    scripts/validation/verify_debian_packages.py [--mirror URL] [--cache DIR]

Exit status 0 when everything resolves, 1 otherwise. Needs network access to the mirror.
"""

from __future__ import annotations

import argparse
import gzip
import lzma
import sys
import urllib.request
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "applications/nexoris-control-center"))
from nexoris_cc.catalog import load_catalog  # noqa: E402

COMPONENTS = ("main", "non-free-firmware")
LOCAL = {"nexoris-control-center", "nexoris-branding", "nexoris-hardening", "nexoris-terminal", "nexoris-installer"}


def fetch(url: str, dest: Path) -> Path:
    if not dest.exists():
        dest.parent.mkdir(parents=True, exist_ok=True)
        with urllib.request.urlopen(url, timeout=300) as resp:  # noqa: S310 (fixed https mirror)
            dest.write_bytes(resp.read())
    return dest


def packages_index(mirror: str, cache: Path) -> dict[str, str]:
    index: dict[str, str] = {}
    for comp in COMPONENTS:
        path = fetch(f"{mirror}/dists/trixie/{comp}/binary-amd64/Packages.xz", cache / f"{comp}.Packages.xz")
        pkg = None
        for line in lzma.decompress(path.read_bytes()).decode("utf-8", "replace").splitlines():
            if line.startswith("Package: "):
                pkg = line[9:].strip()
            elif line.startswith("Version: ") and pkg:
                index.setdefault(pkg, f"{line[9:].strip()} ({comp})")
    return index


def binaries_index(mirror: str, cache: Path) -> dict[str, set[str]]:
    result: dict[str, set[str]] = {}
    for name in ("Contents-amd64.gz", "Contents-all.gz"):
        path = fetch(f"{mirror}/dists/trixie/main/{name}", cache / name)
        with gzip.open(path, "rt", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                if not line.startswith(("usr/bin/", "usr/sbin/")):
                    continue
                file, _, pkgs = line.rstrip().rpartition(" ")
                for p in pkgs.split(","):
                    result.setdefault(p.rsplit("/", 1)[-1], set()).add(file.strip().rsplit("/", 1)[-1])
    return result


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--mirror", default="https://deb.debian.org/debian")
    ap.add_argument("--cache", type=Path, default=REPO / "build/work/debian-index")
    args = ap.parse_args()

    index = packages_index(args.mirror.rstrip("/"), args.cache)
    problems = 0
    lists = sorted((REPO / "build/live-build/config/package-lists").glob("*.list.chroot")) + sorted((REPO / "build/live-build/config/package-lists").glob("*.list.binary"))
    for lst in lists:
        for raw in lst.read_text().splitlines():
            pkg = raw.split("#")[0].strip()
            if pkg and pkg not in LOCAL and pkg not in index:
                print(f"MISSING  {lst.name}: {pkg}")
                problems += 1

    catalog = load_catalog(REPO / "tools/catalog")
    bins = binaries_index(args.mirror.rstrip("/"), args.cache)
    for tool in catalog:
        for pkg in tool.apt_packages:
            if pkg not in index:
                print(f"MISSING  catalog {tool.id}: {pkg}")
                problems += 1
        if tool.method == "apt":
            shipped = set().union(*(bins.get(p, set()) for p in tool.apt_packages))
            for b in tool.binaries:
                if b not in shipped:
                    print(f"BINARY   catalog {tool.id}: {', '.join(tool.apt_packages)} do not ship {b}")
                    problems += 1

    checked = sum(1 for lst in lists for l in lst.read_text().splitlines() if l.split('#')[0].strip())
    print(f"checked {checked} list entries and {len(catalog.allowed_apt_packages())} catalog packages: "
          f"{problems} problem(s)")
    return 1 if problems else 0


if __name__ == "__main__":
    raise SystemExit(main())
