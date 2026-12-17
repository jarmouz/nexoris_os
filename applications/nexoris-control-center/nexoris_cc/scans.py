"""Scan profiles: scope-checked, logged launches of approved scanner configurations.

A profile is a fixed argv template. The only user input is the target list, and
every target is validated (``scope.parse_entry`` rules) and checked against the
project's authorised scope before anything runs:

* IPs and hostnames must be in scope; a hostname whose DNS answer is an
  explicitly excluded address is refused.
* A CIDR target must lie entirely inside one in-scope range; excluded addresses
  inside it are passed to nmap as ``--exclude``.
* Web profiles take URLs (or hostnames, turned into https:// URLs) checked
  against URL, domain and wildcard entries.

The project must be open (not closed/archived), inside its authorisation window,
and carry an authorisation reference; Red Team projects also need Rules of
Engagement valid today. Scanners run unprivileged (nmap TCP connect scans), with
argv lists only, never a shell.
"""

from __future__ import annotations

import ipaddress
import shutil
import socket
import subprocess
from dataclasses import dataclass, field
from datetime import date, datetime, timezone
from pathlib import Path
from typing import Callable
from urllib.parse import urlsplit

from nexoris_cc import importers, paths
from nexoris_cc.db import Database
from nexoris_cc.scope import Scope, ScopeError, parse_entry

#: Never launch one run against more addresses than this.
MAX_ADDRESSES = 65536


@dataclass(frozen=True)
class Profile:
    id: str
    name: str
    tool_id: str
    binary: str
    intensity: str            # safe | active | intrusive
    target_kind: str          # network | web
    args: tuple[str, ...]     # {out} = output file, {targets_file} = one target per line
    output_ext: str
    parser: str               # nmap-xml | nuclei-jsonl | whatweb-json
    description: str
    targets_in_file: bool = False


PROFILES: tuple[Profile, ...] = (
    Profile("nmap-discovery", "Host discovery", "nmap", "nmap", "safe", "network",
            ("-sn", "-T3", "--stats-every", "30s", "-oX", "{out}"), "xml", "nmap-xml",
            "Which hosts answer (no port scan). Unprivileged TCP/ICMP-less discovery."),
    Profile("nmap-top", "Top 1000 TCP ports + service versions", "nmap", "nmap", "active", "network",
            ("-sT", "-sV", "--version-light", "-T3", "--top-ports", "1000", "--stats-every", "30s", "-oX", "{out}"),
            "xml", "nmap-xml", "TCP connect scan of the 1000 most common ports with light version detection."),
    Profile("nmap-all", "All 65535 TCP ports", "nmap", "nmap", "active", "network",
            ("-sT", "-p-", "-T3", "--stats-every", "30s", "-oX", "{out}"), "xml", "nmap-xml",
            "TCP connect scan of every port. Slow; use on few hosts."),
    Profile("nmap-scripts", "Default safe NSE scripts", "nmap", "nmap", "active", "network",
            ("-sT", "-sV", "-T3", "--top-ports", "1000", "--script", "default and safe", "--stats-every", "30s",
             "-oX", "{out}"), "xml", "nmap-xml",
            "Top ports with nmap's scripts that are both 'default' and 'safe' (no exploitation, no brute force)."),
    Profile("nuclei-safe", "Nuclei templates without DoS, fuzzing or intrusive checks", "nuclei", "nuclei",
            "intrusive", "web",
            ("-l", "{targets_file}", "-jsonl", "-o", "{out}", "-silent", "-no-color", "-disable-update-check",
             "-no-interactsh", "-rate-limit", "50", "-exclude-tags", "dos,fuzz,intrusive"),
            "jsonl", "nuclei-jsonl",
            "Sends real requests that probe for vulnerabilities; findings are imported with their severity.",
            targets_in_file=True),
    Profile("whatweb", "Web technology fingerprint", "whatweb", "whatweb", "safe", "web",
            ("--color=never", "-a", "1", "--log-json={out}"), "json", "whatweb-json",
            "One request per URL (aggression level 1); identifies servers, frameworks and CMSs."),
)

PROFILE_BY_ID = {p.id: p for p in PROFILES}


class LaunchError(ValueError):
    """The scan may not run; the message says why."""


@dataclass
class PreparedScan:
    project_id: int
    profile: Profile
    argv: list[str]
    targets: list[str]
    output: Path
    exclusions: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    targets_file: Path | None = None


Resolver = Callable[[str], list[str]]


def system_resolver(host: str) -> list[str]:
    try:
        infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
    except socket.gaierror:
        return []
    return sorted({info[4][0] for info in infos})


def find_binary(name: str) -> str | None:
    found = shutil.which(name)
    if found:
        return found
    for d in paths.user_bin_dirs():
        candidate = d / name
        if candidate.is_file():
            return str(candidate)
    return None


def check_project(db: Database, project_id: int, today: date | None = None) -> None:
    project = db.project(project_id)
    if project is None:
        raise LaunchError("no such project")
    today = today or datetime.now(timezone.utc).date()
    if project["status"] in ("closed", "archived"):
        raise LaunchError(f"the project is {project['status']}; reopen it before testing")
    if project["kind"] in ("pentest", "redteam") and not project["authorization_ref"].strip():
        raise LaunchError("the project has no authorisation reference")
    if project["start_date"] and today.isoformat() < project["start_date"]:
        raise LaunchError(f"the authorisation window starts on {project['start_date']}")
    if project["end_date"] and today.isoformat() > project["end_date"]:
        raise LaunchError(f"the authorisation window ended on {project['end_date']}")
    if project["kind"] == "redteam" and db.active_roe(project_id, today.isoformat()) is None:
        raise LaunchError("no Rules of Engagement valid today are recorded for this engagement")


def _address_count(target: str) -> int:
    try:
        return ipaddress.ip_network(target, strict=False).num_addresses
    except ValueError:
        return 1


def validate_targets(scope: Scope, profile: Profile, raw_targets: list[str],
                     resolver: Resolver = system_resolver) -> tuple[list[str], list[str], list[str]]:
    """Return (targets, nmap exclusions, warnings); raise LaunchError for any refused target."""
    targets: list[str] = []
    exclusions: list[str] = []
    warnings: list[str] = []
    if not raw_targets:
        raise LaunchError("no targets given")
    has_ip_scope = any(e.in_scope and e.kind in ("ip", "cidr") for e in scope.entries)
    for raw in raw_targets:
        raw = raw.strip()
        if not raw:
            continue
        if raw.startswith("-"):
            raise LaunchError(f"{raw!r}: targets cannot start with '-'")
        try:
            entry = parse_entry(raw, allow_wide=True)
        except ScopeError as exc:
            raise LaunchError(f"{raw!r}: {exc}") from None
        if profile.target_kind == "web":
            if entry.kind in ("cidr", "wildcard"):
                raise LaunchError(f"{raw}: web profiles take URLs or single hosts")
            url = entry.value if entry.kind == "url" else f"https://{entry.value}"
            if urlsplit(url).scheme not in ("http", "https"):
                raise LaunchError(f"{raw}: only http and https URLs")
            allowed, reason = scope.check(url)
            if not allowed:
                raise LaunchError(f"{url}: {reason}")
            _check_resolution(scope, urlsplit(url).hostname or "", resolver, has_ip_scope, warnings)
            targets.append(url)
            continue
        # network profiles
        if entry.kind == "url":
            entry = parse_entry(urlsplit(entry.value).hostname or "", allow_wide=True)
        if entry.kind == "wildcard":
            raise LaunchError(f"{raw}: a wildcard cannot be scanned; name the hosts")
        if entry.kind == "cidr":
            allowed, reason, excl = scope.check_network(entry.value)
            if not allowed:
                raise LaunchError(f"{entry.value}: {reason}")
            exclusions.extend(x for x in excl if x not in exclusions)
        else:
            allowed, reason = scope.check(entry.value)
            if not allowed:
                raise LaunchError(f"{entry.value}: {reason}")
            if entry.kind == "domain":
                _check_resolution(scope, entry.value, resolver, has_ip_scope, warnings)
        targets.append(entry.value)
    if not targets:
        raise LaunchError("no targets given")
    total = sum(_address_count(t) for t in targets)
    if total > MAX_ADDRESSES:
        raise LaunchError(f"{total} addresses in one run; the limit is {MAX_ADDRESSES}. Split the targets.")
    return targets, exclusions, warnings


def _check_resolution(scope: Scope, host: str, resolver: Resolver, has_ip_scope: bool, warnings: list[str]) -> None:
    try:
        ipaddress.ip_address(host)
        return
    except ValueError:
        pass
    addresses = resolver(host)
    if not addresses:
        warnings.append(f"{host} does not resolve from this machine")
    for addr in addresses:
        allowed, reason = scope.check(addr)
        if not allowed and reason.startswith("explicitly excluded"):
            raise LaunchError(f"{host} resolves to {addr}, which is {reason}")
        if not allowed and has_ip_scope:
            warnings.append(f"{host} resolves to {addr}, which is not in the IP scope; "
                            "make sure the authorisation covers it")


def prepare(db: Database, project_id: int, profile_id: str, raw_targets: list[str],
            today: date | None = None, resolver: Resolver = system_resolver,
            binary: str | None = None) -> PreparedScan:
    profile = PROFILE_BY_ID.get(profile_id)
    if profile is None:
        raise LaunchError(f"unknown scan profile {profile_id!r}")
    check_project(db, project_id, today)
    targets, exclusions, warnings = validate_targets(db.scope(project_id), profile, raw_targets, resolver)
    exe = binary or find_binary(profile.binary)
    if exe is None:
        raise LaunchError(f"{profile.binary} is not installed; install '{profile.tool_id}' from the Tool Manager")
    folder = db.project_folder(project_id, "scans")
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    output = folder / f"{stamp}-{profile.id}.{profile.output_ext}"
    n = 1
    while output.exists():
        n += 1
        output = folder / f"{stamp}-{profile.id}-{n}.{profile.output_ext}"
    targets_file = None
    if profile.targets_in_file:
        targets_file = output.with_suffix(".targets.txt")
        targets_file.write_text("\n".join(targets) + "\n")
    argv = [exe] + [a.replace("{out}", str(output)).replace("{targets_file}", str(targets_file or "")) for a in profile.args]
    if exclusions and profile.parser == "nmap-xml":
        argv += ["--exclude", ",".join(exclusions)]
    if not profile.targets_in_file:
        argv += targets
    return PreparedScan(project_id, profile, argv, targets, output, exclusions, warnings, targets_file)


def start(db: Database, prepared: PreparedScan) -> int:
    return db.start_scan_run(prepared.project_id, prepared.profile.tool_id, prepared.profile.id, prepared.argv,
                             prepared.targets, str(prepared.output))


def complete(db: Database, prepared: PreparedScan, run_id: int, exit_code: int | None, cancelled: bool = False) -> str:
    """Record the end of a run and import its output; returns a one-line summary."""
    if cancelled:
        summary = "cancelled"
        status = "cancelled"
    elif not prepared.output.is_file() or prepared.output.stat().st_size == 0:
        status = "failed" if exit_code else "finished"
        summary = f"no output (exit {exit_code})" if exit_code else "no results"
    else:
        try:
            result = importers.import_file(db, prepared.project_id, prepared.profile.parser, prepared.output, run_id)
            summary = result.summary()
            status = "finished" if exit_code == 0 else "failed"
            if exit_code:
                summary += f" (exit {exit_code})"
        except importers.ImportError_ as exc:
            status, summary = "failed", f"output could not be imported: {exc}"
    db.finish_scan_run(run_id, exit_code, status, summary)
    if prepared.output.is_file() and prepared.output.stat().st_size:
        db.add_evidence(prepared.project_id, prepared.output, f"{prepared.profile.name} output (run {run_id})",
                        description=" ".join(prepared.argv), kind="scan-output")
    return summary


def run(db: Database, prepared: PreparedScan, timeout: float | None = None) -> tuple[int, str]:
    """Run synchronously (CLI and tests). The GUI runs the same argv with QProcess."""
    run_id = start(db, prepared)
    try:
        proc = subprocess.run(prepared.argv, stdin=subprocess.DEVNULL, capture_output=True, timeout=timeout)
        code = proc.returncode
    except subprocess.TimeoutExpired:
        return run_id, complete(db, prepared, run_id, None, cancelled=True)
    return run_id, complete(db, prepared, run_id, code)
