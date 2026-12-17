"""Verified, per-user installs of upstream release binaries (catalog method ``release``).

Some tools are not packaged in Debian and are distributed by their authors as
release binaries on GitHub. This module installs them without privileges and
without a shell:

1. ask the GitHub API for the latest release of the repository named in the
   (root-owned) catalog recipe;
2. download only the assets the recipe names, over HTTPS, from GitHub hosts,
   with a size limit;
3. verify them, and refuse to install anything that does not verify:
   * ``checksums``: the SHA-256 listed in the release's checksum file must
     match. This proves integrity against the release, not who made it (the
     checksum file comes from the same place);
   * ``minisign``: a detached minisign signature checked with the public key
     pinned in the catalog. This proves the upstream signer made the file;
4. extract only the named binaries (by base name: archive paths are never
   used), install them under ``~/.local/share/nexoris/releases/<tool>/<version>``
   and link them into ``~/.local/bin``;
5. record what was installed and how it was verified in ``manifest.json``.

Command line (used by the Control Center, one argv, no shell)::

    nexoris-release install|update|remove|status|latest TOOL_ID
"""

from __future__ import annotations

import hashlib
import io
import json
import os
import re
import shutil
import ssl
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.parse
import urllib.request
import zipfile
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

from nexoris_cc import paths
from nexoris_cc.catalog import Tool, load_catalog

GITHUB_API = "https://api.github.com"
#: Hosts release downloads may come from (GitHub redirects asset downloads to its object storage).
DOWNLOAD_HOSTS = frozenset({
    "api.github.com", "github.com", "objects.githubusercontent.com", "release-assets.githubusercontent.com",
})
MAX_DOWNLOAD = 400 * 1024 * 1024
MAX_METADATA = 8 * 1024 * 1024
USER_AGENT = "nexoris-release/1.0"
VERSION_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+\-]{0,63}$")
SHA256_LINE_RE = re.compile(r"^([0-9a-fA-F]{64})\s+\*?(\S+)\s*$")

Log = Callable[[str], None]


class ReleaseError(Exception):
    """The release cannot be installed safely; ``str(exc)`` says why."""


@dataclass(frozen=True)
class Release:
    tag: str
    version: str
    assets: dict[str, str]  # name -> download URL
    url: str


# -- network -------------------------------------------------------------

def _check_url(url: str) -> None:
    parts = urllib.parse.urlsplit(url)
    if parts.scheme != "https" or parts.hostname not in DOWNLOAD_HOSTS:
        raise ReleaseError(f"refusing to download from {url!r}: only HTTPS from GitHub hosts is allowed")


class _GuardedRedirects(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        _check_url(newurl)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _context() -> ssl.SSLContext:
    return ssl.create_default_context()


def fetch(url: str, limit: int, accept: str = "application/octet-stream") -> bytes:
    _check_url(url)
    opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=_context()), _GuardedRedirects())
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, "Accept": accept})
    try:
        with opener.open(req, timeout=60) as resp:
            data = resp.read(limit + 1)
    except OSError as exc:
        raise ReleaseError(f"download failed: {url}: {exc}") from exc
    if len(data) > limit:
        raise ReleaseError(f"{url} is larger than the {limit // (1024 * 1024)} MiB limit")
    return data


def latest_release(repo: str) -> Release:
    if not re.fullmatch(r"[A-Za-z0-9_.\-]+/[A-Za-z0-9_.\-]+", repo):
        raise ReleaseError(f"invalid GitHub repository {repo!r}")
    url = f"{GITHUB_API}/repos/{repo}/releases/latest"
    try:
        data = json.loads(fetch(url, MAX_METADATA, accept="application/vnd.github+json"))
        tag = data["tag_name"]
        assets = {a["name"]: a["browser_download_url"] for a in data.get("assets", [])}
    except (ValueError, KeyError, TypeError) as exc:
        raise ReleaseError(f"unexpected answer from {url}") from exc
    if not VERSION_RE.match(tag):
        raise ReleaseError(f"refusing release tag {tag!r}")
    version = tag[1:] if tag[:1] in "vV" and tag[1:2].isdigit() else tag
    return Release(tag, version, assets, data.get("html_url", ""))


# -- recipe --------------------------------------------------------------

def recipe(tool: Tool) -> dict:
    inst = tool.install
    if tool.method != "release" or "github" not in inst:
        raise ReleaseError(f"{tool.name} has no automated release recipe")
    return inst


def _asset_names(inst: dict, version: str) -> list[dict]:
    return [{"name": a["name"].format(version=version), "binaries": a.get("binaries", [])} for a in inst["assets"]]


def verify_checksums(files: dict[str, bytes], checksum_text: str) -> dict[str, str]:
    """Return {name: sha256}; raise if any file is missing from the checksum file or differs."""
    listed: dict[str, str] = {}
    for line in checksum_text.splitlines():
        m = SHA256_LINE_RE.match(line.strip())
        if m:
            listed[m.group(2).lstrip("./")] = m.group(1).lower()
    result = {}
    for name, data in files.items():
        digest = hashlib.sha256(data).hexdigest()
        if name not in listed:
            raise ReleaseError(f"{name} is not listed in the release checksum file")
        if listed[name] != digest:
            raise ReleaseError(f"checksum mismatch for {name}: expected {listed[name]}, got {digest}")
        result[name] = digest
    return result


def verify_minisign(path: Path, signature: Path, public_key: str) -> str:
    """Verify with the minisign tool; return its trusted comment."""
    if shutil.which("minisign") is None:
        raise ReleaseError("minisign is not installed (Debian package: minisign); cannot verify the signature")
    proc = subprocess.run(["minisign", "-V", "-m", str(path), "-x", str(signature), "-P", public_key],
                          capture_output=True, text=True, timeout=60)
    if proc.returncode != 0:
        raise ReleaseError(f"signature verification failed for {path.name}: {(proc.stderr or proc.stdout).strip()}")
    trusted = [l.split(":", 1)[1].strip() for l in proc.stdout.splitlines() if l.startswith("Trusted comment:")]
    return trusted[0] if trusted else ""


def extract_binaries(name: str, data: bytes, wanted: list[str]) -> dict[str, bytes]:
    """Return {binary: bytes} for the wanted base names inside a .tar.gz/.zip (or the raw asset)."""
    found: dict[str, bytes] = {}
    if name.endswith((".tar.gz", ".tgz")):
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as tar:
            for member in tar.getmembers():
                base = os.path.basename(member.name)
                if member.isfile() and base in wanted and base not in found:
                    found[base] = tar.extractfile(member).read()
    elif name.endswith(".zip"):
        with zipfile.ZipFile(io.BytesIO(data)) as zf:
            for info in zf.infolist():
                base = os.path.basename(info.filename)
                if not info.is_dir() and base in wanted and base not in found:
                    found[base] = zf.read(info)
    else:
        if len(wanted) != 1:
            raise ReleaseError(f"{name} is a single file; the recipe must name exactly one binary for it")
        found[wanted[0]] = data
    missing = sorted(set(wanted) - set(found))
    if missing:
        raise ReleaseError(f"{name} does not contain {', '.join(missing)}")
    return found


# -- install state -------------------------------------------------------

def tool_dir(tool_id: str) -> Path:
    return paths.data_dir() / "releases" / tool_id


def bin_dir() -> Path:
    path = Path.home() / ".local/bin"
    path.mkdir(parents=True, exist_ok=True)
    return path


def manifest(tool_id: str) -> dict | None:
    try:
        return json.loads((tool_dir(tool_id) / "manifest.json").read_text())
    except (OSError, ValueError):
        return None


def _is_ours(tool_id: str, link: Path) -> bool:
    root = tool_dir(tool_id).resolve()
    return link.is_symlink() and root in Path(os.readlink(link)).resolve().parents


def _unlink_ours(tool_id: str, names: list[str]) -> None:
    for name in names:
        link = bin_dir() / name
        if _is_ours(tool_id, link):
            link.unlink()


def install(tool: Tool, log: Log = print, release: Release | None = None) -> dict:
    inst = recipe(tool)
    release = release or latest_release(inst["github"])
    log(f"Latest release of {inst['github']}: {release.tag}")
    assets = _asset_names(inst, release.version)

    names = [a["name"] for a in assets]
    for n in names:
        if n not in release.assets:
            raise ReleaseError(f"release {release.tag} has no asset {n}")
    files = {}
    for n in names:
        log(f"Downloading {n}")
        files[n] = fetch(release.assets[n], MAX_DOWNLOAD)

    verification: dict = {"assets": {n: hashlib.sha256(d).hexdigest() for n, d in files.items()}}
    if "checksums" in inst:
        cname = inst["checksums"].format(version=release.version)
        if cname not in release.assets:
            raise ReleaseError(f"release {release.tag} has no checksum file {cname}")
        log(f"Verifying SHA-256 against {cname}")
        verify_checksums(files, fetch(release.assets[cname], MAX_METADATA).decode("utf-8", "replace"))
        verification["checksums"] = cname
    if "minisign" in inst:
        key = inst["minisign"]
        with tempfile.TemporaryDirectory() as tmp:
            comments = {}
            for n, data in files.items():
                sig = f"{n}.minisig"
                if sig not in release.assets:
                    raise ReleaseError(f"release {release.tag} has no signature {sig}")
                (Path(tmp) / n).write_bytes(data)
                (Path(tmp) / sig).write_bytes(fetch(release.assets[sig], MAX_METADATA))
                log(f"Verifying minisign signature of {n}")
                comments[n] = verify_minisign(Path(tmp) / n, Path(tmp) / sig, key)
        verification["minisign_key"] = key
        verification["trusted_comments"] = comments
    if "checksums" not in verification and "minisign_key" not in verification:
        raise ReleaseError(f"{tool.name}: the recipe names no verification; refusing to install")

    binaries: dict[str, bytes] = {}
    for a in assets:
        binaries.update(extract_binaries(a["name"], files[a["name"]], a["binaries"]))

    for name in binaries:
        link = bin_dir() / name
        if (link.exists() or link.is_symlink()) and not _is_ours(tool.id, link):
            raise ReleaseError(f"{link} already exists and is not managed by NEXORIS; remove it first")

    previous = manifest(tool.id)
    target = tool_dir(tool.id) / release.version
    if target.exists():
        shutil.rmtree(target)
    target.mkdir(parents=True)
    for name, data in binaries.items():
        out = target / name
        out.write_bytes(data)
        out.chmod(0o755)
    _unlink_ours(tool.id, list(binaries))
    for name in binaries:
        link = bin_dir() / name
        link.symlink_to(target / name)
        log(f"Installed {link} -> {target / name}")
    if previous and previous.get("version") != release.version:
        shutil.rmtree(tool_dir(tool.id) / previous["version"], ignore_errors=True)

    record = {
        "tool": tool.id, "repository": inst["github"], "tag": release.tag, "version": release.version,
        "release_url": release.url, "binaries": sorted(binaries), "verification": verification,
        "installed_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }
    (tool_dir(tool.id) / "manifest.json").write_text(json.dumps(record, indent=2) + "\n")
    return record


def remove(tool: Tool, log: Log = print) -> None:
    record = manifest(tool.id)
    if record is None:
        raise ReleaseError(f"{tool.name} is not installed by NEXORIS")
    _unlink_ours(tool.id, record.get("binaries", []))
    shutil.rmtree(tool_dir(tool.id))
    log(f"Removed {tool.name} {record.get('version', '')}")


def update(tool: Tool, log: Log = print) -> dict | None:
    inst = recipe(tool)
    current = manifest(tool.id)
    release = latest_release(inst["github"])
    if current and current.get("version") == release.version:
        log(f"{tool.name} {release.version} is already the latest release")
        return None
    return install(tool, log, release)


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    ops = ("install", "update", "remove", "status", "latest")
    if len(argv) != 2 or argv[0] not in ops:
        print(f"usage: nexoris-release {{{'|'.join(ops)}}} TOOL_ID", file=sys.stderr)
        return 64
    op, tool_id = argv
    tool = load_catalog().get(tool_id)
    if tool is None:
        print(f"nexoris-release: unknown tool {tool_id!r}", file=sys.stderr)
        return 64
    try:
        if op == "install":
            install(tool)
        elif op == "update":
            update(tool)
        elif op == "remove":
            remove(tool)
        elif op == "status":
            print(json.dumps(manifest(tool.id), indent=2))
        else:
            print(latest_release(recipe(tool)["github"]).version)
    except ReleaseError as exc:
        print(f"nexoris-release: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
