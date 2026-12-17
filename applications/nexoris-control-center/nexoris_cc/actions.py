"""Build the exact command for installing, updating or removing a catalog tool.

Every command is an argv list derived only from the catalog (which is root-owned
on an installed system). No free text typed by the user is ever interpolated,
and nothing is passed through a shell.

Privileged operations (Debian packages) go through ``pkexec`` to the NEXORIS
helper, which re-validates the request against its own copy of the catalog.
Everything else runs unprivileged in the user's home.
"""

from __future__ import annotations

import os
import shutil
from dataclasses import dataclass

from nexoris_cc import paths
from nexoris_cc.catalog import Tool

OPERATIONS = ("install", "update", "remove")


class ActionUnavailable(Exception):
    """The operation cannot be automated for this tool; ``str(exc)`` explains why."""


@dataclass(frozen=True)
class Command:
    argv: tuple[str, ...]
    privileged: bool
    description: str
    env: tuple[tuple[str, str], ...] = ()

    def display(self) -> str:
        return " ".join(self.argv)


def _require(binary: str, package_hint: str) -> None:
    if shutil.which(binary) is None:
        raise ActionUnavailable(f"'{binary}' is not installed (Debian package: {package_hint}).")


def build_command(tool: Tool, operation: str) -> Command:
    if operation not in OPERATIONS:
        raise ValueError(f"unknown operation {operation!r}")
    inst = tool.install
    method = tool.method

    if method == "apt":
        verb = {"install": "install", "update": "upgrade", "remove": "remove"}[operation]
        return Command(
            ("pkexec", str(paths.HELPER_PATH), f"apt-{verb}", *tool.apt_packages),
            privileged=True,
            description=f"{operation} Debian package(s) {', '.join(tool.apt_packages)} through the NEXORIS helper",
        )

    if method == "pipx":
        _require("pipx", "pipx")
        spec = inst["spec"]
        name = spec.split("@")[0].rstrip("/").rsplit("/", 1)[-1].removesuffix(".git") if spec.startswith("git+") else spec
        argv = {
            "install": ("pipx", "install", spec),
            "update": ("pipx", "upgrade", name),
            "remove": ("pipx", "uninstall", name),
        }[operation]
        return Command(argv, False, f"pipx {operation} {name} into ~/.local (per-user, isolated venv)")

    if method == "go":
        if operation == "remove":
            bins = ", ".join(tool.binaries)
            raise ActionUnavailable(f"Remove {bins} from ~/go/bin to uninstall.")
        _require("go", "golang-go")
        # GOTOOLCHAIN=auto lets Go fetch a newer toolchain from proxy.golang.org when the module needs it.
        return Command(("go", "install", "-v", inst["module"]), False,
                       f"go install {inst['module']} into ~/go/bin", env=(("GOTOOLCHAIN", "auto"),))

    if method == "cargo":
        _require("cargo", "cargo")
        if operation == "remove":
            return Command(("cargo", "uninstall", inst["crate"]), False, f"cargo uninstall {inst['crate']}")
        pin = ("--version", inst["version"]) if "version" in inst else ()
        return Command(("cargo", "install", "--locked", inst["crate"], *pin), False,
                       f"cargo install {inst['crate']}{' ' + inst['version'] if pin else ''} into ~/.cargo/bin")

    if method == "git":
        _require("git", "git")
        dest = paths.user_tools_dir() / tool.id
        if operation == "install":
            argv = ["git", "clone", "--depth", str(inst.get("depth", 1)), "--", inst["repo"], str(dest)]
            return Command(tuple(argv), False, f"clone {inst['repo']} into {dest}")
        if operation == "update":
            return Command(("git", "-C", str(dest), "pull", "--ff-only"), False, f"update checkout {dest}")
        raise ActionUnavailable(f"Delete {dest} to uninstall.")

    if method == "container":
        image = inst.get("image")
        if not image:
            raise ActionUnavailable(
                "This tool is a multi-container service; deploy it from the Lab manager (Phase 7). "
                f"Upstream instructions: {tool.docs}"
            )
        _require("podman", "podman")
        if operation == "remove":
            return Command(("podman", "image", "rm", image), False, f"remove image {image}")
        return Command(("podman", "pull", image), False, f"pull {image} into the rootless image store")

    if method == "release" and "github" in inst:
        verb = {"install": "install", "update": "update", "remove": "remove"}[operation]
        verified = "minisign signature" if "minisign" in inst else "SHA-256 checksum file"
        return Command((*paths.release_cli(), verb, tool.id), False,
                       f"{operation} the latest upstream release into ~/.local (verified by {verified})")

    if method == "release":
        raise ActionUnavailable(
            f"Download the release from {inst['url']} and verify it ({inst['verify']}) before use. "
            "NEXORIS has no automated recipe for this release yet."
        )
    if method == "vendor":
        raise ActionUnavailable(
            f"This is vendor software under its own licence. Download it from {inst['url']} and accept the vendor terms."
        )
    raise ActionUnavailable(f"unsupported install method {method!r}")


def command_env(cmd: Command) -> dict[str, str]:
    env = dict(os.environ)
    env.update(dict(cmd.env))
    return env
