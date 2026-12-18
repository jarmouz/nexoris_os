#!/usr/bin/env python3
"""Produce and verify a signed SHA256SUMS manifest for NEXORIS OS release artifacts.

A release ships the ISOs and VM images alongside a single ``SHA256SUMS`` file and
a detached signature made with the NEXORIS release key, so anyone can confirm an
download is both intact (checksum) and authentic (signature), not just intact.

Sign::

    sign_release.py --dir build/dist/iso --gnupghome /secure/nexoris-gnupg [--generate-key]

writes, next to the artifacts:

    SHA256SUMS       # "<sha256>  <basename>" for every matched artifact
    SHA256SUMS.gpg   # detached, armored signature of SHA256SUMS
    SHA256SUMS.asc   # clearsigned copy (manifest + signature in one file)
    nexoris-release-key.asc  # the public key, for manual import / docs

Verify (no secret key needed — only the public key)::

    sign_release.py --verify --dir build/dist/iso --keyring nexoris-release-key.asc

checks the signature over SHA256SUMS and then every checksum for the artifacts
present in the directory, and exits non-zero if the signature is bad or any file
fails. Missing artifacts are reported but do not fail verification (a mirror may
carry only some images); at least one listed file must be present and verified.

The private release key is operational infrastructure kept OFFLINE and is never
committed. --generate-key makes a throwaway key for CI/local use, exactly as in
build_apt_repo.py, so the sign -> verify chain can be exercised self-consistently.

Requires: gpg, sha256sum.
"""
from __future__ import annotations

import argparse
import hashlib
import os
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from build_apt_repo import ensure_key, have, run  # noqa: E402

DEFAULT_PATTERNS = ("*.iso", "*.ova", "*.vdi", "*.vmdk", "*.qcow2", "*.tar.zst", "*.tar.xz")


def matched_files(directory: Path, patterns) -> list[Path]:
    seen: dict[str, Path] = {}
    for pat in patterns:
        for f in sorted(directory.glob(pat)):
            if f.is_file():
                seen[f.name] = f
    # Deterministic order by filename.
    return [seen[name] for name in sorted(seen)]


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def sign(directory: Path, patterns, gnupghome: Path, generate: bool) -> int:
    files = matched_files(directory, patterns)
    if not files:
        raise SystemExit(f"no release artifacts matching {patterns} in {directory}")
    manifest = directory / "SHA256SUMS"
    # GNU coreutils format: "<hash><two spaces><basename>", so `sha256sum -c` reads it.
    manifest.write_text("".join(f"{sha256(f)}  {f.name}\n" for f in files))

    fpr = ensure_key(gnupghome, generate)
    env = dict(os.environ, GNUPGHOME=str(gnupghome))
    for extra in (["--detach-sign", "--armor", "-o", "SHA256SUMS.gpg"],
                  ["--clearsign", "-o", "SHA256SUMS.asc"]):
        run(["gpg", "--batch", "--yes", "--local-user", fpr, *extra, "SHA256SUMS"],
            cwd=directory, env=env)
    asc = subprocess.run(["gpg", "--batch", "--yes", "--armor", "--export", fpr],
                         env=env, capture_output=True, text=True, check=True).stdout
    (directory / "nexoris-release-key.asc").write_text(asc)

    print(f"signed {len(files)} artifact(s) in {directory}")
    for f in files:
        print(f"  {f.name}")
    print(f"  manifest: {manifest}")
    print(f"  signature: {directory / 'SHA256SUMS.gpg'} (+ clearsigned SHA256SUMS.asc)")
    print(f"  release key {fpr} -> {directory / 'nexoris-release-key.asc'}")
    return 0


def verify(directory: Path, keyring: Path) -> int:
    manifest = directory / "SHA256SUMS"
    sig = directory / "SHA256SUMS.gpg"
    if not manifest.exists() or not sig.exists():
        raise SystemExit(f"missing {manifest.name} or {sig.name} in {directory}")
    if not keyring.exists():
        raise SystemExit(f"public key not found: {keyring}")

    with tempfile.TemporaryDirectory() as td:
        gnupghome = Path(td) / "gnupg"
        gnupghome.mkdir()
        os.chmod(gnupghome, 0o700)
        env = dict(os.environ, GNUPGHOME=str(gnupghome))
        run(["gpg", "--batch", "--import", str(keyring)], env=env,
            capture_output=True)
        res = subprocess.run(["gpg", "--batch", "--verify", str(sig), str(manifest)],
                             env=env, capture_output=True, text=True)
        if res.returncode != 0:
            sys.stderr.write(res.stderr)
            print("SIGNATURE: BAD — manifest is not signed by this key")
            return 1
        if "Good signature" not in res.stderr:
            print("SIGNATURE: BAD")
            return 1
    print("SIGNATURE: good (SHA256SUMS signed by the NEXORIS release key)")

    # Check checksums for the artifacts that are actually present.
    entries = [ln.split("  ", 1) for ln in manifest.read_text().splitlines() if ln.strip()]
    present = [(h, name) for h, name in entries if (directory / name).exists()]
    missing = [name for _, name in entries if not (directory / name).exists()]
    if not present:
        print("no listed artifacts are present to verify")
        return 1
    bad = 0
    for want, name in present:
        got = sha256(directory / name)
        ok = got == want
        print(f"  {'OK  ' if ok else 'FAIL'} {name}")
        if not ok:
            bad += 1
    for name in missing:
        print(f"  --   {name} (not present, skipped)")
    if bad:
        print(f"CHECKSUMS: {bad} FAILED")
        return 1
    print(f"CHECKSUMS: {len(present)} verified"
          + (f", {len(missing)} absent" if missing else ""))
    return 0


def main(argv=None) -> int:
    repo_root = Path(__file__).resolve().parents[2]
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--dir", type=Path, default=repo_root / "build/dist/iso",
                    help="directory holding the release artifacts (and the manifest)")
    ap.add_argument("--patterns", nargs="+", default=list(DEFAULT_PATTERNS),
                    help="filename globs to include in the manifest")
    ap.add_argument("--verify", action="store_true", help="verify an existing signed manifest")
    ap.add_argument("--keyring", type=Path, help="public key to verify against (--verify)")
    ap.add_argument("--gnupghome", type=Path,
                    help="GnuPG home with the release secret key (signing)")
    ap.add_argument("--generate-key", action="store_true",
                    help="create a throwaway signing key in --gnupghome if none exists (CI/test)")
    a = ap.parse_args(argv)

    for tool in ("gpg", "sha256sum"):
        if not have(tool):
            raise SystemExit(f"required tool not found: {tool}")

    if a.verify:
        if not a.keyring:
            raise SystemExit("--verify requires --keyring <public key>")
        return verify(a.dir, a.keyring)
    if not a.gnupghome:
        raise SystemExit("signing requires --gnupghome (and --generate-key for CI/test)")
    return sign(a.dir, a.patterns, a.gnupghome, a.generate_key)


if __name__ == "__main__":
    sys.exit(main())
