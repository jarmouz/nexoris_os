"""Functional tests for scripts/build/inject-initrd-theme.sh.

The injector splices the NEXORIS Plymouth theme straight into a live initrd's
cpio, independent of update-initramfs (which drops the theme in the clean CI
container). These tests build a tiny two-segment initrd (uncompressed microcode
"early" cpio + compressed main cpio), inject into it, and assert the theme is
then visible to lsinitramfs -- the exact check validate-iso.sh runs.
"""
import os
import shutil
import subprocess
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
INJECTOR = REPO / "scripts" / "build" / "inject-initrd-theme.sh"
CHECK = "usr/share/plymouth/themes/nexoris/nexoris.plymouth"

pytestmark = pytest.mark.skipif(
    not all(shutil.which(t) for t in ("cpio", "gzip", "lsinitramfs")),
    reason="cpio/gzip/lsinitramfs not available",
)


def _run(cmd, **kw):
    return subprocess.run(cmd, check=True, **kw)


def _make_chroot(root: Path):
    """A fake chroot carrying the theme files and a plymouth plugin."""
    theme = root / "usr/share/plymouth/themes/nexoris"
    theme.mkdir(parents=True)
    (theme / "nexoris.plymouth").write_text("[Plymouth Theme]\nName=NEXORIS\n")
    (theme / "nexoris.script").write_text("# script\n")
    (theme / "animation-0001.png").write_bytes(b"\x89PNG\r\n")
    plug = root / "usr/lib/x86_64-linux-gnu/plymouth"
    plug.mkdir(parents=True)
    (plug / "two-step.so").write_bytes(b"\x7fELF-fake")
    (plug / "label.so").write_bytes(b"\x7fELF-fake")


def _cpio(tree: Path) -> bytes:
    out = subprocess.run(
        ["bash", "-c", "cd '%s' && find . -print0 | sort -z | cpio -o -H newc --quiet --null" % tree],
        check=True, stdout=subprocess.PIPE,
    )
    return out.stdout


def _make_initrd(path: Path, with_early: bool, compress: str):
    """Build a tiny initrd: optional uncompressed early cpio + compressed main."""
    base = path.parent
    main_tree = base / "main"
    (main_tree / "etc").mkdir(parents=True)
    (main_tree / "etc/hello").write_text("hi\n")
    (main_tree / "init").write_text("#!/bin/sh\n")
    main_cpio = _cpio(main_tree)
    comp = {
        "gzip": ["gzip", "-c"],
        "zstd": ["zstd", "-q", "-c"],
        "xz": ["xz", "--check=crc32", "-c"],
    }[compress]
    main_comp = subprocess.run(comp, input=main_cpio, check=True, stdout=subprocess.PIPE).stdout

    blob = b""
    if with_early:
        early_tree = base / "early"
        (early_tree / "kernel/x86/microcode").mkdir(parents=True)
        (early_tree / "kernel/x86/microcode/GenuineIntel.bin").write_bytes(b"\x00" * 32)
        blob += _cpio(early_tree)
        # pad to 4 bytes like real initrds
        if len(blob) % 4:
            blob += b"\x00" * (4 - len(blob) % 4)
    blob += main_comp
    path.write_bytes(blob)


def _theme_count(img: Path) -> int:
    out = subprocess.run(["lsinitramfs", str(img)], stdout=subprocess.PIPE, text=True)
    return sum(1 for line in out.stdout.splitlines() if CHECK in line)


@pytest.mark.parametrize("with_early", [True, False])
@pytest.mark.parametrize("compress", ["gzip", "zstd", "xz"])
def test_injects_theme_into_initrd(tmp_path, with_early, compress):
    if not shutil.which(compress):
        pytest.skip(f"{compress} not available")
    chroot = tmp_path / "chroot"
    _make_chroot(chroot)
    img = tmp_path / "initrd.img"
    _make_initrd(img, with_early=with_early, compress=compress)

    assert _theme_count(img) == 0, "theme must be absent before injection"

    _run([str(INJECTOR), str(img), str(chroot)])

    # theme file is present and lsinitramfs can still parse the whole archive
    assert _theme_count(img) >= 1
    listing = subprocess.run(["lsinitramfs", str(img)], stdout=subprocess.PIPE, text=True).stdout
    assert "usr/share/plymouth/themes/default.plymouth" in listing
    assert "etc/hello" in listing, "existing main-segment files must survive"
    if with_early:
        assert "kernel/x86/microcode/GenuineIntel.bin" in listing, "early segment must survive"


def test_idempotent_when_theme_already_present(tmp_path):
    chroot = tmp_path / "chroot"
    _make_chroot(chroot)
    img = tmp_path / "initrd.img"
    _make_initrd(img, with_early=True, compress="gzip")
    _run([str(INJECTOR), str(img), str(chroot)])
    first = _theme_count(img)
    # second run must detect the theme and leave the image valid
    _run([str(INJECTOR), str(img), str(chroot)])
    assert _theme_count(img) >= 1
    assert first >= 1


def test_noop_without_theme_in_chroot(tmp_path):
    chroot = tmp_path / "chroot"
    (chroot / "usr").mkdir(parents=True)
    img = tmp_path / "initrd.img"
    _make_initrd(img, with_early=False, compress="gzip")
    # must exit 0 and not touch the image when the chroot has no theme
    _run([str(INJECTOR), str(img), str(chroot)])
    assert _theme_count(img) == 0


def test_injector_is_executable_and_wired_into_build():
    assert os.access(INJECTOR, os.X_OK), "injector must be executable"
    build = (REPO / "scripts/build/build-iso.sh").read_text()
    assert "inject-initrd-theme.sh" in build, "build-iso.sh must call the injector"
    assert build.index("inject_initrd_theme") < build.index("run_stage binary"), \
        "injection must run before the binary stage copies the initrd"
