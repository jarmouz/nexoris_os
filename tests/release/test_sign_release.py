"""Tests for the signed SHA256SUMS release manifest (scripts/release/sign_release.py)."""
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
SCRIPT = REPO / "scripts/release/sign_release.py"

pytestmark = pytest.mark.skipif(shutil.which("gpg") is None or shutil.which("sha256sum") is None,
                                reason="gpg/sha256sum not available")


def run(args, **kw):
    return subprocess.run([sys.executable, str(SCRIPT), *args], capture_output=True, text=True, **kw)


@pytest.fixture
def signed(tmp_path):
    dist = tmp_path / "dist"
    dist.mkdir()
    (dist / "nexoris-core-1.0-amd64.hybrid.iso").write_bytes(os.urandom(4096))
    (dist / "nexoris-core-1.0-amd64.ova").write_bytes(os.urandom(2048))
    (dist / "notes.txt").write_text("not an artifact")  # must be ignored
    gnupg = tmp_path / "gnupg"
    r = run(["--dir", str(dist), "--gnupghome", str(gnupg), "--generate-key"])
    assert r.returncode == 0, r.stderr
    return dist


def test_manifest_lists_only_artifacts(signed):
    sums = (signed / "SHA256SUMS").read_text().splitlines()
    names = {ln.split("  ", 1)[1] for ln in sums}
    assert names == {"nexoris-core-1.0-amd64.hybrid.iso", "nexoris-core-1.0-amd64.ova"}
    for artifacts in (signed / "SHA256SUMS.gpg", signed / "SHA256SUMS.asc",
                      signed / "nexoris-release-key.asc"):
        assert artifacts.exists()
    # Each line is "<64 hex>  <name>" (coreutils format for `sha256sum -c`).
    for ln in sums:
        h, _, name = ln.partition("  ")
        assert len(h) == 64 and all(c in "0123456789abcdef" for c in h)


def test_verify_accepts_good_manifest(signed):
    r = run(["--verify", "--dir", str(signed), "--keyring", str(signed / "nexoris-release-key.asc")])
    assert r.returncode == 0, r.stderr + r.stdout
    assert "SIGNATURE: good" in r.stdout and "CHECKSUMS: 2 verified" in r.stdout


def test_verify_rejects_tampered_artifact(signed):
    (signed / "nexoris-core-1.0-amd64.ova").write_bytes(os.urandom(2048))  # same size, new bytes
    r = run(["--verify", "--dir", str(signed), "--keyring", str(signed / "nexoris-release-key.asc")])
    assert r.returncode == 1
    assert "SIGNATURE: good" in r.stdout      # signature over the manifest is still valid
    assert "FAIL nexoris-core-1.0-amd64.ova" in r.stdout and "CHECKSUMS: 1 FAILED" in r.stdout


def test_verify_rejects_tampered_manifest(signed):
    text = (signed / "SHA256SUMS").read_text()
    (signed / "SHA256SUMS").write_text(text.replace("nexoris-core-1.0-amd64.ova", "evil.ova"))
    r = run(["--verify", "--dir", str(signed), "--keyring", str(signed / "nexoris-release-key.asc")])
    assert r.returncode == 1
    assert "SIGNATURE: BAD" in r.stdout


def test_verify_rejects_wrong_key(signed, tmp_path):
    other = tmp_path / "other"
    other.mkdir(mode=0o700)
    subprocess.run(["gpg", "--batch", "--passphrase", "", "--quick-gen-key", "Imposter <x@y.invalid>",
                    "ed25519", "sign"], env=dict(os.environ, GNUPGHOME=str(other)),
                   capture_output=True, check=True)
    wrong = tmp_path / "wrong.asc"
    wrong.write_text(subprocess.run(["gpg", "--armor", "--export"], env=dict(os.environ, GNUPGHOME=str(other)),
                                     capture_output=True, text=True, check=True).stdout)
    r = run(["--verify", "--dir", str(signed), "--keyring", str(wrong)])
    assert r.returncode == 1
    assert "SIGNATURE: BAD" in r.stdout


def test_verify_skips_absent_artifacts_but_needs_one(signed, tmp_path):
    # A mirror that carries only the manifest + one image still verifies that image.
    mirror = tmp_path / "mirror"
    mirror.mkdir()
    for f in ("SHA256SUMS", "SHA256SUMS.gpg", "nexoris-release-key.asc", "nexoris-core-1.0-amd64.ova"):
        shutil.copy2(signed / f, mirror / f)
    r = run(["--verify", "--dir", str(mirror), "--keyring", str(mirror / "nexoris-release-key.asc")])
    assert r.returncode == 0, r.stderr + r.stdout
    assert "nexoris-core-1.0-amd64.hybrid.iso (not present, skipped)" in r.stdout
    assert "CHECKSUMS: 1 verified, 1 absent" in r.stdout
