"""Security status: build the privileged status commands and parse their output.

The Settings page reads the system's security posture through the NEXORIS helper
(firewall, AppArmor, file integrity, audit) and from world-readable configuration
(automatic updates). Every privileged read is a fixed argv through ``pkexec`` to
the helper — no shell, no free text. The functions here are pure so they can be
unit-tested without root.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path

from nexoris_cc import paths

# Read-only status actions the helper exposes.
STATUS_ACTIONS = ("firewall-status", "apparmor-status", "integrity-check", "audit-status")
# Actions that change state (confirm in the UI).
WRITE_ACTIONS = ("integrity-init",)


def helper_command(action: str) -> tuple[str, ...]:
    """argv to run a helper status/maintenance action through pkexec."""
    if action not in STATUS_ACTIONS and action not in WRITE_ACTIONS:
        raise ValueError(f"unknown security action {action!r}")
    return ("pkexec", str(paths.HELPER_PATH), action)


# --- AppArmor ------------------------------------------------------------------
@dataclass(frozen=True)
class ApparmorSummary:
    loaded: bool
    profiles: int
    enforce: int
    complain: int
    processes: int


def parse_apparmor(json_text: str) -> ApparmorSummary:
    """Summarise `aa-status --json`. Missing fields default to 0/unknown."""
    try:
        data = json.loads(json_text)
    except (ValueError, TypeError):
        return ApparmorSummary(False, 0, 0, 0, 0)
    profiles = data.get("profiles", {}) or {}
    modes = list(profiles.values())
    enforce = sum(1 for m in modes if m == "enforce")
    complain = sum(1 for m in modes if m == "complain")
    procs = data.get("processes", {}) or {}
    nproc = sum(len(v) for v in procs.values()) if isinstance(procs, dict) else 0
    return ApparmorSummary(True, len(modes), enforce, complain, nproc)


# --- AIDE integrity ------------------------------------------------------------
@dataclass(frozen=True)
class IntegrityResult:
    ran: bool
    differences: bool
    summary: str


def parse_integrity(output: str, exit_code: int | None = None) -> IntegrityResult:
    """Interpret `aide --check` output (exit code is unreliable across versions)."""
    if not output.strip():
        return IntegrityResult(False, False, "no output")
    low = output.lower()
    if "found no differences" in low:
        return IntegrityResult(True, False, "No differences: the system matches the integrity database.")
    m = re.search(r"total number of entries:\s*(\d+)", low)
    changed = re.search(r"changed entries:\s*(\d+)", low)
    added = re.search(r"added entries:\s*(\d+)", low)
    removed = re.search(r"removed entries:\s*(\d+)", low)
    if "found differences" in low or (changed or added or removed):
        parts = []
        for label, mo in (("added", added), ("removed", removed), ("changed", changed)):
            if mo:
                parts.append(f"{mo.group(1)} {label}")
        detail = ", ".join(parts) if parts else "differences found"
        return IntegrityResult(True, True, f"Integrity differences detected: {detail}. Review before trusting the system.")
    if "couldn't open file" in low or "database" in low and "does not" in low:
        return IntegrityResult(False, False, "No integrity database yet — build the baseline first.")
    return IntegrityResult(True, False, output.strip().splitlines()[-1][:200])


# --- audit ---------------------------------------------------------------------
def parse_audit(output: str) -> tuple[bool, str]:
    """`auditctl -s` → (enabled, short detail without repeating the enabled flag)."""
    enabled = False
    detail = {}
    for line in output.splitlines():
        parts = line.split()
        if len(parts) >= 2:
            detail[parts[0]] = parts[1]
        if parts and parts[0] == "enabled":
            enabled = parts[-1] not in ("0", "")
    if not output.strip():
        return False, "no output"
    bits = [f"{k} {detail[k]}" for k in ("failure", "backlog_limit", "lost") if k in detail]
    return enabled, ", ".join(bits) if bits else "running"


# --- automatic updates (world-readable config) ---------------------------------
def auto_updates_enabled(apt_conf_dir: Path = Path("/etc/apt/apt.conf.d")) -> tuple[bool, str]:
    """Read whether unattended-upgrades is enabled from the APT configuration."""
    text = ""
    for name in ("20nexoris-auto-upgrades", "20auto-upgrades"):
        f = apt_conf_dir / name
        if f.is_file():
            text += f.read_text(errors="replace")
    if not text:
        return False, "automatic updates are not configured"
    unattended = re.search(r'APT::Periodic::Unattended-Upgrade\s+"(\d+)"', text)
    lists = re.search(r'APT::Periodic::Update-Package-Lists\s+"(\d+)"', text)
    on = bool(unattended and unattended.group(1) != "0")
    detail = (f"update lists: {'daily' if lists and lists.group(1) != '0' else 'off'}, "
              f"unattended upgrades: {'on' if on else 'off'}")
    return on, detail
