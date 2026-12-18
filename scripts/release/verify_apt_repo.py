#!/usr/bin/env python3
"""Verify a signed NEXORIS APT repository the way a real apt client would.

Given a repository built by build_apt_repo.py, this:
  1. serves it over HTTP on localhost;
  2. points apt at it through a deb822 sources entry with Signed-By set to the
     repository's exported keyring, in a throwaway apt root;
  3. runs `apt-get update` — must succeed with the signature verified;
  4. confirms the NEXORIS packages are offered from the repo, and downloads one;
  5. TAMPERS with the Packages index and runs `apt-get update` again — must FAIL
     (apt refuses an index whose checksum no longer matches the signed Release);
  6. restores the index and confirms update succeeds again.

Exercises the exact chain an installed NEXORIS system uses to receive updates.
No root required: everything lives under a throwaway apt root.

Usage: verify_apt_repo.py --repo build/dist/repo [--suite stable] [--component main] [--arch amd64]
"""
from __future__ import annotations

import argparse
import http.server
import os
import shutil
import socketserver
import subprocess
import sys
import threading
from pathlib import Path

results: list[bool] = []


def check(ok: bool, desc: str, detail: str = "") -> None:
    results.append(bool(ok))
    print(f"  {'PASS' if ok else 'FAIL'} {desc}" + (f" — {detail}" if detail and not ok else ""), flush=True)


def serve(directory: Path) -> tuple[socketserver.TCPServer, int]:
    handler = lambda *a, **k: http.server.SimpleHTTPRequestHandler(*a, directory=str(directory), **k)
    httpd = socketserver.TCPServer(("127.0.0.1", 0), handler)
    httpd.allow_reuse_address = True
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    return httpd, httpd.server_address[1]


def apt_env(root: Path, repo_url: str, keyring: Path, suite: str, comp: str, arch: str) -> list[str]:
    """Common apt-get options for a self-contained throwaway apt root."""
    for d in ("etc/apt/sources.list.d", "etc/apt/preferences.d", "etc/apt/apt.conf.d",
              "var/lib/apt/lists/partial", "var/lib/dpkg", "var/cache/apt/archives/partial"):
        (root / d).mkdir(parents=True, exist_ok=True)
    (root / "var/lib/dpkg/status").touch()
    (root / "etc/apt/sources.list.d/nexoris.sources").write_text(
        "Types: deb\n"
        f"URIs: {repo_url}\n"
        f"Suites: {suite}\n"
        f"Components: {comp}\n"
        f"Architectures: {arch}\n"
        f"Signed-By: {keyring}\n")
    return [
        "-o", f"Dir::Etc={root}/etc/apt",
        "-o", f"Dir::Etc::sourcelist=",                      # only sources.list.d
        "-o", f"Dir::Etc::sourceparts={root}/etc/apt/sources.list.d",
        "-o", f"Dir::State={root}/var/lib/apt",
        "-o", f"Dir::State::status={root}/var/lib/dpkg/status",
        "-o", f"Dir::Cache={root}/var/cache/apt",
        "-o", f"APT::Architecture={arch}",
        "-o", "Acquire::Languages=none",
        # The download sandbox drops to the _apt user, which cannot read a repo/apt
        # root under a private scratch dir; run unsandboxed for this throwaway root.
        "-o", "APT::Sandbox::User=root",
    ]


def apt_get(opts: list[str], *args: str) -> subprocess.CompletedProcess:
    return subprocess.run(["apt-get", *opts, *args], capture_output=True, text=True)


def main(argv=None) -> int:
    repo_root = Path(__file__).resolve().parents[2]
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--repo", type=Path, default=repo_root / "build/dist/repo")
    ap.add_argument("--work", type=Path, default=Path("/tmp/nexoris-repo-verify"))
    ap.add_argument("--suite", default="stable")
    ap.add_argument("--component", default="main")
    ap.add_argument("--arch", default="amd64")
    a = ap.parse_args(argv)
    if not shutil.which("apt-get"):
        raise SystemExit("apt-get not found")
    repo = a.repo.resolve()
    keyring = repo / "nexoris-archive-keyring.gpg"
    if not keyring.exists():
        raise SystemExit(f"keyring not found: {keyring}")
    if a.work.exists():
        shutil.rmtree(a.work)
    a.work.mkdir(parents=True)
    httpd, port = serve(repo)
    url = f"http://127.0.0.1:{port}"
    try:
        root = a.work / "aptroot"
        opts = apt_env(root, url, keyring, a.suite, a.component, a.arch)
        # 3. update — signature must verify.
        up = apt_get(opts, "update")
        ok = up.returncode == 0 and "NO_PUBKEY" not in up.stderr and "not signed" not in (up.stderr + up.stdout).lower()
        check(ok, "apt-get update succeeds with the NEXORIS Signed-By keyring",
              (up.stdout + up.stderr)[-400:])
        # 4. packages offered from the repo + downloadable.
        pol = subprocess.run(["apt-cache", *opts, "policy", "nexoris-hardening"],
                             capture_output=True, text=True)
        offered = url in pol.stdout and "nexoris" in pol.stdout.lower() and "(none)" not in pol.stdout.split("Candidate:")[-1].splitlines()[0]
        check(offered, "nexoris-hardening is offered from the NEXORIS repo (apt-cache policy)",
              pol.stdout[-300:] + pol.stderr[-200:])
        dl = apt_get(opts, "download", "nexoris-control-center")  # downloads to cwd
        deb = list(Path.cwd().glob("nexoris-control-center_*.deb"))
        check(dl.returncode == 0 and bool(deb),
              "apt-get download fetches a NEXORIS package (checksum verified against signed index)",
              dl.stderr[-300:])
        for f in deb:
            f.unlink()
        # 5. tamper: corrupt every Packages index variant (apt fetches .gz/.xz by
        #    preference); update must now FAIL against the signed Release checksums.
        bindir = repo / f"dists/{a.suite}/{a.component}/binary-{a.arch}"
        variants = {p: p.read_bytes() for p in bindir.glob("Packages*")}
        for p in variants:
            p.write_bytes(variants[p] + b"\x00tampered")
        shutil.rmtree(root / "var/lib/apt/lists", ignore_errors=True)
        tamper = apt_get(opts, "update")
        combined = (tamper.stdout + tamper.stderr).lower()
        rejected = tamper.returncode != 0 or "hash sum mismatch" in combined or "does not match" in combined
        check(rejected, "a tampered Packages index is REJECTED (hash mismatch vs signed Release)",
              combined[-400:])
        for p, data in variants.items():
            p.write_bytes(data)
        # 6. restore → update succeeds again.
        shutil.rmtree(root / "var/lib/apt/lists", ignore_errors=True)
        again = apt_get(opts, "update")
        check(again.returncode == 0, "update succeeds again after restoring the index", again.stderr[-300:])
    finally:
        httpd.shutdown()
    passed = sum(results)
    print(f"Result: {passed} passed, {len(results) - passed} failed")
    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(main())
