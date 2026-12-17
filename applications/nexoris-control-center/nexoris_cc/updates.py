"""Version and update tracking, provenance and dependency details for catalog tools.

Everything here is read-only and unprivileged. Latest versions come from the
source the tool is installed from:

* apt      the local APT cache (``apt-cache policy``); refresh it with "Refresh package lists"
* pipx     the PyPI JSON API (pypi.org)
* release  the GitHub releases API
* go       the Go module proxy (proxy.golang.org), for the module the binary was built from
* cargo    the crates.io API
* git      ``git ls-remote`` of the upstream repository
Container images and vendor downloads are not tracked (``podman pull`` and the
vendor's updater handle them).
"""

from __future__ import annotations

import json
import re
import shutil
import subprocess
import urllib.parse
import urllib.request
from dataclasses import dataclass
from pathlib import Path

from nexoris_cc import paths
from nexoris_cc.catalog import Tool
from nexoris_cc.toolstatus import ToolStatus, _pipx_name, apt_candidates, find_binary

USER_AGENT = "nexoris-control-center/1.0 (update check)"
SPDX_RE = re.compile(r"^[A-Za-z0-9.+\-]+$")


@dataclass(frozen=True)
class UpdateInfo:
    installed: str
    latest: str = ""
    available: bool | None = None  # None: unknown / not tracked
    source: str = ""
    error: str = ""

    @property
    def label(self) -> str:
        if self.error:
            return f"update check failed: {self.error}"
        if self.available is None:
            return f"not tracked ({self.source})" if self.source else "not tracked"
        if self.available:
            return f"update available: {self.latest}"
        return "up to date"


def _run(argv: list[str], timeout: int = 30) -> tuple[int, str]:
    if shutil.which(argv[0]) is None:
        return 127, ""
    try:
        proc = subprocess.run(argv, capture_output=True, text=True, timeout=timeout)
    except (subprocess.TimeoutExpired, OSError):
        return 124, ""
    return proc.returncode, proc.stdout


def _get_json(url: str) -> dict:
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, "Accept": "application/json"})
    with urllib.request.urlopen(req, timeout=20) as resp:
        return json.loads(resp.read(4 * 1024 * 1024))


def _norm(version: str) -> str:
    version = version.strip()
    return version[1:] if version[:1] in "vV" and version[1:2].isdigit() else version


def debian_newer(candidate: str, installed: str) -> bool:
    rc, _ = _run(["dpkg", "--compare-versions", candidate, "gt", installed])
    return rc == 0


def go_build_info(binary: Path) -> tuple[str, str]:
    """(module path, version) from ``go version -m`` (empty strings if unknown)."""
    rc, out = _run(["go", "version", "-m", str(binary)])
    for line in out.splitlines():
        parts = line.split()
        if rc == 0 and len(parts) >= 3 and parts[0] == "mod":
            return parts[1], parts[2]
    return "", ""


def go_proxy_escape(module: str) -> str:
    """Module path case-encoding used by the Go module proxy (uppercase -> !lowercase)."""
    return "".join(f"!{c.lower()}" if c.isupper() else c for c in module)


def cargo_installed() -> dict[str, str]:
    rc, out = _run(["cargo", "install", "--list"])
    result = {}
    for line in out.splitlines() if rc == 0 else []:
        m = re.match(r"^(\S+) v(\S+?):?$", line.strip())
        if m and not line.startswith(" "):
            result[m.group(1)] = m.group(2)
    return result


def check(tool: Tool, status: ToolStatus) -> UpdateInfo:
    """Latest-version check for one installed tool (network access for non-apt methods)."""
    inst, method = tool.install, tool.method
    installed = status.version
    if not status.installed:
        return UpdateInfo("", source="not installed")
    try:
        if method == "apt":
            pkg = inst["package"]
            cand = apt_candidates([pkg]).get(pkg, "")
            if not cand:
                return UpdateInfo(installed, source="APT cache", error="no candidate in the APT cache")
            return UpdateInfo(installed, cand, debian_newer(cand, installed), "APT cache")

        if method == "pipx":
            if inst["spec"].startswith("git+"):
                if "@" in inst["spec"][4:]:
                    return UpdateInfo(installed, source=f"pinned to {inst['spec'].rsplit('@', 1)[1]} in the catalog")
                return UpdateInfo(installed, source="installed from git; Update pulls the latest commit")
            name = _pipx_name(inst["spec"])
            latest = _get_json(f"https://pypi.org/pypi/{urllib.parse.quote(name)}/json")["info"]["version"]
            return UpdateInfo(installed, latest, _norm(latest) != _norm(installed), "PyPI")

        if method == "release" and "github" in inst:
            from nexoris_cc.release import latest_release
            latest = latest_release(inst["github"]).version
            return UpdateInfo(installed, latest, _norm(latest) != _norm(installed), "GitHub releases")

        if method == "go":
            binary = next((b for b in (find_binary(n) for n in tool.binaries) if b), None)
            module, version = go_build_info(binary) if binary else ("", "")
            if not module:
                return UpdateInfo(installed, source="Go module proxy", error="no Go build information in the binary")
            data = _get_json(f"https://proxy.golang.org/{go_proxy_escape(module)}/@latest")
            latest = data["Version"]
            return UpdateInfo(version, latest, _norm(latest) != _norm(version), "Go module proxy")

        if method == "cargo":
            crate = inst["crate"]
            if "version" in inst:
                return UpdateInfo(installed, source=f"pinned to {inst['version']}: newer releases need a newer Rust "
                                                    "than Debian 13's")
            version = cargo_installed().get(crate, installed)
            latest = _get_json(f"https://crates.io/api/v1/crates/{urllib.parse.quote(crate)}")["crate"]["max_stable_version"]
            return UpdateInfo(version, latest, _norm(latest) != _norm(version), "crates.io")

        if method == "git":
            dest = paths.user_tools_dir() / tool.id
            rc_l, local = _run(["git", "-C", str(dest), "rev-parse", "HEAD"])
            rc_r, remote = _run(["git", "ls-remote", "--", inst["repo"], "HEAD"], timeout=60)
            if rc_l or rc_r or not remote.split():
                return UpdateInfo(installed, source="git", error="could not compare with the upstream repository")
            local, remote = local.strip(), remote.split()[0]
            return UpdateInfo(local[:12], remote[:12], local != remote, "upstream git HEAD")
    except (OSError, ValueError, KeyError) as exc:
        return UpdateInfo(installed, source=method, error=str(exc)[:200])
    except Exception as exc:  # ReleaseError and anything unexpected from the network
        return UpdateInfo(installed, source=method, error=str(exc)[:200])
    return UpdateInfo(installed, source="container images and vendor downloads are updated by their own tools")


def check_all(tools: list[Tool], statuses: dict[str, ToolStatus]) -> dict[str, UpdateInfo]:
    return {t.id: check(t, statuses[t.id]) for t in tools if statuses.get(t.id) and statuses[t.id].installed}


# -- provenance and dependencies -----------------------------------------

def apt_origin(package: str, policy_output: str | None = None) -> str:
    """Where the installed (or else the candidate) version comes from, per ``apt-cache policy``."""
    out = policy_output if policy_output is not None else _run(["apt-cache", "policy", "--", package])[1]
    lines = out.splitlines()
    versions = [i for i, l in enumerate(lines) if re.match(r"^ (\*\*\*| {3}) \S+ \d+$", l)]
    chosen = next((i for i in versions if lines[i].startswith(" ***")), versions[0] if versions else None)
    if chosen is None:
        return ""
    for follow in lines[chosen + 1:]:
        if not follow.startswith("        "):
            break
        if "/var/lib/dpkg/status" not in follow:
            return " ".join(follow.split()[1:])
    return ""


def apt_depends(package: str) -> str:
    rc, out = _run(["apt-cache", "show", "--no-all-versions", "--", package])
    for line in out.splitlines() if rc == 0 else []:
        if line.startswith("Depends:"):
            return line.split(":", 1)[1].strip()
    return ""


def provenance(tool: Tool) -> str:
    """Plain-language statement of where the tool comes from and what was verified."""
    inst, method = tool.install, tool.method
    if method == "apt":
        origin = apt_origin(inst["package"])
        return ("Debian archive: APT verifies the Release file against the Debian archive keys and every package "
                "against its SHA-256 in the signed index." + (f" Source: {origin}." if origin else ""))
    if method == "pipx":
        if inst["spec"].startswith("git+"):
            return f"Git source {inst['spec'][4:]} built by pip in an isolated venv (no signature verification)."
        return f"PyPI project {_pipx_name(inst['spec'])} over HTTPS, installed by pip into an isolated venv (no signature verification)."
    if method == "go":
        return (f"Go module {inst['module']} built from source; go install checks every module against the "
                "sum.golang.org checksum transparency log.")
    if method == "cargo":
        return f"crates.io crate {inst['crate']} built from source with its Cargo.lock (--locked); crate checksums come from the index."
    if method == "git":
        return f"Git clone of {inst['repo']} over HTTPS (commits are not signature-verified)."
    if method == "container":
        source = inst.get("image") or inst.get("compose") or inst.get("build")
        return f"Container {source}, pulled over HTTPS by Podman (tag, not digest-pinned)."
    if method == "release":
        if "github" not in inst:
            return f"Manual download from {inst['url']}; verify it yourself ({inst['verify']})."
        from nexoris_cc.release import manifest
        record = manifest(tool.id)
        how = ("minisign signature with the key pinned in the catalog" if "minisign" in inst
               else "SHA-256 from the release's checksum file (integrity only; same origin as the file)")
        if record:
            sha = "; ".join(f"{n} sha256 {h[:16]}…" for n, h in record["verification"]["assets"].items())
            return f"GitHub release {record['repository']} {record['tag']}, verified by {how}. {sha}."
        return f"GitHub releases of {inst['github']}, verified by {how} before install."
    if method == "vendor":
        return f"Vendor download from {inst['url']} under the vendor's licence; not redistributed by NEXORIS."
    return ""


def dependencies(tool: Tool) -> str:
    """Dependencies as shown in the Tool Manager (catalog + what the install method needs)."""
    parts = []
    if tool.method == "apt":
        depends = apt_depends(tool.install["package"])
        if depends:
            parts.append(f"Debian: {depends}")
        if tool.dependencies:
            parts.append(f"also installs {', '.join(tool.dependencies)}")
    else:
        needs = {"pipx": "pipx", "go": "golang-go", "cargo": "cargo", "git": "git", "container": "podman",
                 "release": "minisign" if "minisign" in tool.install else ""}.get(tool.method, "")
        if needs:
            parts.append(f"needs the Debian package {needs}")
        if tool.dependencies:
            parts.append(f"system packages: {', '.join(tool.dependencies)}")
    return "; ".join(parts) or "none recorded"


def license_url(license_id: str) -> str:
    first = re.split(r"\s+(?:AND|OR|WITH)\s+", license_id.strip("() "))[0]
    if first.startswith("LicenseRef-") or not SPDX_RE.match(first):
        return ""
    return f"https://spdx.org/licenses/{first}.html"
