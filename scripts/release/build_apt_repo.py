#!/usr/bin/env python3
"""Build a signed NEXORIS OS APT repository from the NEXORIS .deb packages.

This is what makes NEXORIS a distribution you can update: an installed system
with the NEXORIS archive keyring and sources entry can ``apt update && apt
upgrade`` to receive new Control Center, branding, hardening and terminal
packages, with the repository metadata verified against the NEXORIS release key.

Layout produced (standard Debian archive)::

    <out>/
      dists/<suite>/
        Release  InRelease  Release.gpg
        <component>/binary-<arch>/{Packages,Packages.gz,Packages.xz,Release}
      pool/<component>/<p>/<pkg>/<pkg>_<ver>_<arch>.deb
      nexoris-archive-keyring.gpg        # exported public key (what the image ships)

Signing key
-----------
The repository's Release file is signed with the NEXORIS release key. The private
half is operational infrastructure that must be kept OFFLINE (an air-gapped host
or an HSM) and is never stored in this repository. Point --gnupghome at a keyring
that holds it at release time.

For CI and local verification, pass --generate-key: a throwaway key is created in
--gnupghome, used to sign, and its public half exported next to the repo, so the
whole publish → apt-update → verify chain can be exercised self-consistently
without any secret ever being committed.

Usage::

    build_apt_repo.py --debs build/dist/debs --out build/dist/repo \\
        --gnupghome /secure/nexoris-gnupg [--generate-key]

Requires: apt-ftparchive, dpkg-scanpackages (dpkg-dev), gpg, gzip, xz.
"""
from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import sys
from pathlib import Path

ORIGIN = "NEXORIS"
LABEL = "NEXORIS OS"
# A real, memorable signer identity. The matching secret key lives offline.
KEY_UID = "NEXORIS OS Archive Automatic Signing Key <maintainers@nexoris.invalid>"


def run(cmd: list[str], **kw) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, check=True, **kw)


def have(tool: str) -> bool:
    return shutil.which(tool) is not None


def ensure_key(gnupghome: Path, generate: bool) -> str:
    """Return the fingerprint of the secret signing key in gnupghome."""
    gnupghome.mkdir(parents=True, exist_ok=True)
    os.chmod(gnupghome, 0o700)
    env = dict(os.environ, GNUPGHOME=str(gnupghome))
    listing = subprocess.run(["gpg", "--list-secret-keys", "--with-colons"],
                             env=env, capture_output=True, text=True).stdout
    fprs = [ln.split(":")[9] for ln in listing.splitlines() if ln.startswith("fpr:")]
    if fprs:
        return fprs[0]
    if not generate:
        raise SystemExit(f"no secret key in {gnupghome} and --generate-key not given.\n"
                         "Point --gnupghome at the offline NEXORIS release keyring, or pass "
                         "--generate-key to create a throwaway key for testing.")
    # Unattended ed25519 key, no passphrase (CI/test only; the real key is protected offline).
    params = f"""%no-protection
Key-Type: eddsa
Key-Curve: ed25519
Key-Usage: sign
Name-Real: NEXORIS OS Archive Automatic Signing Key
Name-Email: maintainers@nexoris.invalid
Expire-Date: 0
%commit
"""
    run(["gpg", "--batch", "--gen-key", "/dev/stdin"], env=env, input=params, text=True)
    listing = subprocess.run(["gpg", "--list-secret-keys", "--with-colons"],
                             env=env, capture_output=True, text=True).stdout
    return next(ln.split(":")[9] for ln in listing.splitlines() if ln.startswith("fpr:"))


def pool_path(deb: Path) -> Path:
    name = deb.name.split("_")[0]
    prefix = name[:4] if name.startswith("lib") else name[0]
    return Path("pool/main") / prefix / name / deb.name


def build(debs: Path, out: Path, suite: str, codename: str, arch: str, component: str,
          gnupghome: Path, fpr: str, version: str) -> None:
    env = dict(os.environ, GNUPGHOME=str(gnupghome))
    debfiles = sorted(debs.glob("*.deb"))
    if not debfiles:
        raise SystemExit(f"no .deb files in {debs}")
    if out.exists():
        shutil.rmtree(out)
    (out / f"dists/{suite}/{component}/binary-{arch}").mkdir(parents=True)
    # 1. Populate the pool.
    for deb in debfiles:
        dst = out / pool_path(deb)
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(deb, dst)
    # 2. Packages index (paths are relative to the repo root).
    pkgs = subprocess.run(["apt-ftparchive", "packages", "pool"],
                          cwd=out, env=env, capture_output=True, text=True, check=True).stdout
    bindir = out / f"dists/{suite}/{component}/binary-{arch}"
    (bindir / "Packages").write_text(pkgs)
    run(["gzip", "-9kf", "Packages"], cwd=bindir)
    run(["xz", "-9kf", "Packages"], cwd=bindir)
    # 3. Per-component binary Release (so apt knows the arch/component).
    (bindir / "Release").write_text(
        f"Archive: {suite}\nOrigin: {ORIGIN}\nLabel: {LABEL}\n"
        f"Component: {component}\nArchitecture: {arch}\n")
    # 4. Top-level Release over the whole dist, with checksums of every index.
    rel = subprocess.run(
        ["apt-ftparchive",
         "-o", f"APT::FTPArchive::Release::Origin={ORIGIN}",
         "-o", f"APT::FTPArchive::Release::Label={LABEL}",
         "-o", f"APT::FTPArchive::Release::Suite={suite}",
         "-o", f"APT::FTPArchive::Release::Codename={codename}",
         "-o", f"APT::FTPArchive::Release::Version={version}",
         "-o", f"APT::FTPArchive::Release::Architectures={arch}",
         "-o", f"APT::FTPArchive::Release::Components={component}",
         "-o", "APT::FTPArchive::Release::Description=NEXORIS OS package repository",
         "release", f"dists/{suite}"],
        cwd=out, env=env, capture_output=True, text=True, check=True).stdout
    reldir = out / f"dists/{suite}"
    (reldir / "Release").write_text(rel)
    # 5. Sign: detached (Release.gpg) and inline (InRelease).
    for extra in (["--detach-sign", "--armor", "-o", "Release.gpg"],
                  ["--clearsign", "-o", "InRelease"]):
        run(["gpg", "--batch", "--yes", "--local-user", fpr, *extra, "Release"], cwd=reldir, env=env)
    # 6. Export the public key (dearmored) — this is what the image ships.
    run(["gpg", "--batch", "--yes", "--export", "--output", str(out / "nexoris-archive-keyring.gpg"), fpr],
        env=env)
    # Also an armored copy for docs/manual import.
    asc = subprocess.run(["gpg", "--batch", "--yes", "--armor", "--export", fpr],
                         env=env, capture_output=True, text=True, check=True).stdout
    (out / "nexoris-archive-keyring.asc").write_text(asc)


def main(argv=None) -> int:
    repo_root = Path(__file__).resolve().parents[2]
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--debs", type=Path, default=repo_root / "build/dist/debs")
    ap.add_argument("--out", type=Path, default=repo_root / "build/dist/repo")
    ap.add_argument("--gnupghome", type=Path, required=True,
                    help="GnuPG home holding the release secret key (offline at release time)")
    ap.add_argument("--generate-key", action="store_true",
                    help="create a throwaway signing key in --gnupghome if none exists (CI/test)")
    ap.add_argument("--suite", default="stable")
    ap.add_argument("--codename", default="trixie")
    ap.add_argument("--arch", default="amd64")
    ap.add_argument("--component", default="main")
    ap.add_argument("--version", default="1.0")
    a = ap.parse_args(argv)
    for tool in ("apt-ftparchive", "gpg", "gzip", "xz"):
        if not have(tool):
            raise SystemExit(f"required tool not found: {tool}")
    fpr = ensure_key(a.gnupghome, a.generate_key)
    build(a.debs, a.out, a.suite, a.codename, a.arch, a.component, a.gnupghome, fpr, a.version)
    print(f"signed repository built at {a.out}")
    print(f"  suite={a.suite} codename={a.codename} component={a.component} arch={a.arch}")
    print(f"  signing key {fpr}")
    print(f"  public keyring: {a.out / 'nexoris-archive-keyring.gpg'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
