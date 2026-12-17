"""Filesystem locations used by the Control Center.

System data (the tool catalog) is read from root-owned locations only, so an
unprivileged user cannot alter what the privileged helper agrees to install.
User data lives under the XDG base directories.
"""

from __future__ import annotations

import os
from pathlib import Path

#: Installed location of the catalog (shipped by the nexoris-control-center package).
SYSTEM_CATALOG_DIR = Path("/usr/share/nexoris/catalog")

#: Development fallback: <repo>/tools/catalog when running from a git checkout.
_REPO_CATALOG_DIR = Path(__file__).resolve().parents[3] / "tools" / "catalog"


def catalog_dir() -> Path:
    override = os.environ.get("NEXORIS_CATALOG_DIR")
    if override:
        return Path(override)
    if SYSTEM_CATALOG_DIR.is_dir():
        return SYSTEM_CATALOG_DIR
    return _REPO_CATALOG_DIR


def _xdg(var: str, default: str) -> Path:
    value = os.environ.get(var)
    return Path(value) if value and os.path.isabs(value) else Path.home() / default


def data_dir() -> Path:
    path = _xdg("XDG_DATA_HOME", ".local/share") / "nexoris"
    path.mkdir(parents=True, exist_ok=True, mode=0o700)
    return path


def config_dir() -> Path:
    path = _xdg("XDG_CONFIG_HOME", ".config") / "nexoris"
    path.mkdir(parents=True, exist_ok=True, mode=0o700)
    return path


def database_path() -> Path:
    override = os.environ.get("NEXORIS_DB")
    return Path(override) if override else data_dir() / "nexoris.db"


def user_tools_dir() -> Path:
    """Where git-based tools are cloned (never on a system path)."""
    path = data_dir() / "tools"
    path.mkdir(parents=True, exist_ok=True, mode=0o700)
    return path


def user_bin_dirs() -> list[Path]:
    """Per-user binary locations populated by pipx, go install and cargo install."""
    home = Path.home()
    gobin = os.environ.get("GOBIN")
    dirs = [home / ".local/bin", Path(gobin) if gobin else home / "go/bin", home / ".cargo/bin"]
    return dirs


#: Control Center navigation icons (installed, or the branding sources in a checkout).
SYSTEM_NAV_ICONS = Path("/usr/share/nexoris/icons/nav")
_REPO_NAV_ICONS = Path(__file__).resolve().parents[3] / "config" / "branding" / "icons" / "nav"


def nav_icon(name: str) -> Path:
    base = SYSTEM_NAV_ICONS if SYSTEM_NAV_ICONS.is_dir() else _REPO_NAV_ICONS
    return base / f"{name}.svg"


HELPER_PATH = Path("/usr/libexec/nexoris/nexoris-helper")
RELEASE_CLI = Path("/usr/bin/nexoris-release")


def release_cli() -> tuple[str, ...]:
    """argv prefix of the verified release installer (installed wrapper, or the module in a checkout)."""
    if RELEASE_CLI.exists():
        return (str(RELEASE_CLI),)
    import sys
    return (sys.executable, "-m", "nexoris_cc.release")
