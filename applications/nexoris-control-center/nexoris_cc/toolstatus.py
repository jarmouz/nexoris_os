"""Detect whether catalog tools are installed, and which version.

Detection is read-only and unprivileged: dpkg-query for Debian packages,
``pipx list --json`` for Python applications, PATH / per-user bin dirs for
Go, Cargo and release binaries, the user's tool directory for git checkouts,
and the rootless Podman image store for containers.
"""

from __future__ import annotations

import json
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable

from nexoris_cc import paths
from nexoris_cc.catalog import Catalog, Tool


@dataclass(frozen=True)
class ToolStatus:
    installed: bool
    version: str = ""
    detail: str = ""

    @property
    def label(self) -> str:
        if self.installed:
            return f"Installed {self.version}".strip()
        return "Not installed"


def _run(argv: list[str], timeout: int = 20) -> tuple[int, str]:
    if shutil.which(argv[0]) is None:
        return 127, ""
    try:
        proc = subprocess.run(argv, capture_output=True, text=True, timeout=timeout)
    except (subprocess.TimeoutExpired, OSError):
        return 124, ""
    return proc.returncode, proc.stdout


def dpkg_status(packages: Iterable[str]) -> dict[str, str]:
    """Return {package: version} for packages that are fully installed."""
    packages = sorted(set(packages))
    if not packages:
        return {}
    # dpkg-query exits 1 if some packages are unknown but still prints the known ones.
    _rc, out = _run(["dpkg-query", "-W", "-f=${Package}\t${db:Status-Abbrev}\t${Version}\n", "--", *packages])
    result = {}
    for line in out.splitlines():
        parts = line.split("\t")
        if len(parts) == 3 and parts[1].startswith("ii"):
            result[parts[0]] = parts[2]
    return result


def apt_candidates(packages: Iterable[str]) -> dict[str, str]:
    """Candidate versions from the local APT cache ({} if apt-cache is unavailable)."""
    packages = sorted(set(packages))
    if not packages:
        return {}
    _rc, out = _run(["apt-cache", "policy", "--", *packages], timeout=60)
    result, current = {}, None
    for line in out.splitlines():
        if line and not line.startswith(" ") and line.endswith(":"):
            current = line[:-1]
        elif current and line.strip().startswith("Candidate:"):
            cand = line.split(":", 1)[1].strip()
            if cand != "(none)":
                result[current] = cand
    return result


def pipx_status() -> dict[str, str]:
    rc, out = _run(["pipx", "list", "--json"])
    if rc != 0 or not out.strip():
        return {}
    try:
        venvs = json.loads(out).get("venvs", {})
    except json.JSONDecodeError:
        return {}
    result = {}
    for name, info in venvs.items():
        meta = info.get("metadata", {}).get("main_package", {})
        result[name.lower()] = meta.get("package_version", "")
        for app in meta.get("apps", []):
            result.setdefault(f"bin:{app}", meta.get("package_version", ""))
    return result


def podman_images() -> set[str]:
    rc, out = _run(["podman", "images", "--format", "json"])
    if rc != 0 or not out.strip():
        return set()
    try:
        images = json.loads(out)
    except json.JSONDecodeError:
        return set()
    names = set()
    for img in images:
        for n in img.get("Names") or []:
            names.add(n)
    return names


def find_binary(name: str) -> Path | None:
    found = shutil.which(name)
    if found:
        return Path(found)
    for d in paths.user_bin_dirs():
        candidate = d / name
        if candidate.is_file() and candidate.stat().st_mode & 0o111:
            return candidate
    return None


def _pipx_name(spec: str) -> str:
    if spec.startswith("git+"):
        return spec[4:].split("@")[0].rstrip("/").rsplit("/", 1)[-1].removesuffix(".git").lower()
    return spec.split("[")[0].split("=")[0].split("<")[0].split(">")[0].lower()


def _go_build_info(binary: Path) -> tuple[str, str]:
    """(package path, module version) recorded by the Go toolchain ('' if not a Go binary)."""
    rc, out = _run(["go", "version", "-m", str(binary)])
    path = version = ""
    for line in out.splitlines() if rc == 0 else []:
        parts = line.split()
        if len(parts) >= 2 and parts[0] == "path":
            path = parts[1]
        elif len(parts) >= 3 and parts[0] == "mod":
            version = parts[2]
    return path, version


def _candidates(name: str) -> list[Path]:
    """Every executable called ``name``: per-user bin dirs first, then PATH."""
    found = []
    for d in paths.user_bin_dirs():
        c = d / name
        if c.is_file() and c.stat().st_mode & 0o111:
            found.append(c)
    which = shutil.which(name)
    if which and Path(which) not in found:
        found.append(Path(which))
    return found


def detect_all(catalog: Catalog) -> dict[str, ToolStatus]:
    """Detect every tool with as few subprocess calls as possible."""
    apt_tools = [t for t in catalog if t.method == "apt"]
    dpkg = dpkg_status(t.install["package"] for t in apt_tools)
    pipx = pipx_status() if any(t.method == "pipx" for t in catalog) else {}
    images = podman_images() if any(t.method == "container" and "image" in t.install for t in catalog) else set()
    return {t.id: detect(t, dpkg=dpkg, pipx=pipx, images=images) for t in catalog}


def detect(tool: Tool, dpkg: dict[str, str] | None = None, pipx: dict[str, str] | None = None,
           images: set[str] | None = None) -> ToolStatus:
    method = tool.method
    if method == "apt":
        pkg = tool.install["package"]
        dpkg = dpkg if dpkg is not None else dpkg_status([pkg])
        if pkg in dpkg:
            return ToolStatus(True, dpkg[pkg], f"Debian package {pkg}")
        return ToolStatus(False, detail=f"Debian package {pkg}")

    if method == "pipx":
        pipx = pipx if pipx is not None else pipx_status()
        name = _pipx_name(tool.install["spec"])
        if name in pipx:
            return ToolStatus(True, pipx[name], f"pipx venv {name}")
        for b in tool.binaries:
            if f"bin:{b}" in pipx:
                return ToolStatus(True, pipx[f"bin:{b}"], "pipx")
        return ToolStatus(False, detail="pipx (per-user)")

    if method == "git":
        checkout = paths.user_tools_dir() / tool.id
        if (checkout / ".git").is_dir():
            return ToolStatus(True, "", f"git checkout {checkout}")
        return ToolStatus(False, detail="git checkout (per-user)")

    if method == "container":
        image = tool.install.get("image")
        if image:
            images = images if images is not None else podman_images()
            normalized = image if image.count("/") >= 1 else f"docker.io/library/{image}"
            if normalized in images:
                return ToolStatus(True, image.rsplit(":", 1)[-1], "podman image")
            return ToolStatus(False, detail=f"container image {image}")
        return ToolStatus(False, detail="container stack (lab manager)")

    if method == "release" and "github" in tool.install:
        from nexoris_cc.release import manifest
        record = manifest(tool.id)
        if record:
            verified = "minisign" if "minisign_key" in record.get("verification", {}) else "SHA-256"
            return ToolStatus(True, record.get("version", ""), f"release {record.get('tag', '')}, verified ({verified})")

    if method == "go":
        # Names collide (Debian's python3-httpx also ships /usr/bin/httpx): only a binary
        # whose Go build information names the catalog's package counts.
        expected = tool.install["module"].split("@")[0].removesuffix("/...")
        for b in tool.binaries:
            for location in _candidates(b):
                path, version = _go_build_info(location)
                if path == expected or path.startswith(expected + "/"):
                    return ToolStatus(True, version, str(location))
        return ToolStatus(False, detail="go install (per-user)")

    # cargo, release, vendor: look for the binary.
    for b in tool.binaries:
        location = find_binary(b)
        if location:
            return ToolStatus(True, "", str(location))
    return ToolStatus(False, detail=f"{method} install")
