"""Authorised target scope: parsing and enforcement.

Every scan profile launched from a workspace is checked against the project's
scope first. Exclusions always win over inclusions, and anything not explicitly
included is out of scope.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from typing import Iterable
from urllib.parse import urlsplit

_LABEL = r"(?!-)[A-Za-z0-9-]{1,63}(?<!-)"
HOSTNAME_RE = re.compile(rf"^(?:{_LABEL}\.)*{_LABEL}\.?$")
WILDCARD_RE = re.compile(rf"^\*\.(?:{_LABEL}\.)+{_LABEL}\.?$")

KINDS = ("ip", "cidr", "domain", "wildcard", "url")

# Ranges that are never valid assessment targets, whatever the scope says.
FORBIDDEN_NETWORKS = (
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("224.0.0.0/4"),   # multicast
    ipaddress.ip_network("240.0.0.0/4"),   # reserved / broadcast
    ipaddress.ip_network("ff00::/8"),      # IPv6 multicast
)

# Wider than this is almost always a typo (e.g. /8 instead of /28) and needs explicit acceptance.
MAX_PREFIX_WITHOUT_CONFIRMATION = {4: 16, 6: 48}


class ScopeError(ValueError):
    pass


@dataclass(frozen=True)
class ScopeEntry:
    kind: str
    value: str
    in_scope: bool = True
    note: str = ""

    @property
    def network(self) -> ipaddress.IPv4Network | ipaddress.IPv6Network | None:
        if self.kind in ("ip", "cidr"):
            return ipaddress.ip_network(self.value, strict=False)
        return None


def _norm_host(host: str) -> str:
    return host.strip().lower().rstrip(".")


def parse_entry(text: str, in_scope: bool = True, note: str = "", allow_wide: bool = False) -> ScopeEntry:
    """Classify and normalise one scope line. Raises ScopeError on invalid input."""
    raw = text.strip()
    if not raw:
        raise ScopeError("empty scope entry")
    if any(c.isspace() for c in raw):
        raise ScopeError(f"whitespace not allowed in scope entry: {raw!r}")

    if raw.lower().startswith(("http://", "https://")):
        parts = urlsplit(raw)
        if not parts.hostname:
            raise ScopeError(f"URL without host: {raw!r}")
        # Validate the host part with the same rules.
        parse_entry(parts.hostname, in_scope, allow_wide=allow_wide)
        return ScopeEntry("url", raw, in_scope, note)

    if WILDCARD_RE.match(raw):
        return ScopeEntry("wildcard", _norm_host(raw), in_scope, note)

    try:
        if "/" in raw:
            net = ipaddress.ip_network(raw, strict=False)
            if any(net.overlaps(f) for f in FORBIDDEN_NETWORKS if f.version == net.version):
                raise ScopeError(f"{raw} overlaps a reserved/multicast range")
            if in_scope and not allow_wide and net.prefixlen < MAX_PREFIX_WITHOUT_CONFIRMATION[net.version]:
                raise ScopeError(
                    f"{net} is wider than /{MAX_PREFIX_WITHOUT_CONFIRMATION[net.version]}; confirm it explicitly"
                )
            return ScopeEntry("cidr", str(net), in_scope, note)
        ip = ipaddress.ip_address(raw)
        if any(ip in f for f in FORBIDDEN_NETWORKS if f.version == ip.version) or ip.is_unspecified:
            raise ScopeError(f"{raw} is a reserved/multicast address")
        return ScopeEntry("ip", str(ip), in_scope, note)
    except ValueError as exc:
        if isinstance(exc, ScopeError):
            raise
        if raw[0].isdigit() and raw.replace(".", "").replace("/", "").isdigit():
            raise ScopeError(f"invalid IP address or network: {raw!r}") from None

    if HOSTNAME_RE.match(raw) and "." in raw.strip("."):
        return ScopeEntry("domain", _norm_host(raw), in_scope, note)
    raise ScopeError(f"not an IP, network, domain, wildcard or URL: {raw!r}")


class Scope:
    """A set of in-scope and excluded entries for one project."""

    def __init__(self, entries: Iterable[ScopeEntry] = ()):
        self.entries = list(entries)

    def _matches(self, entry: ScopeEntry, target: str) -> bool:
        host = target
        if target.lower().startswith(("http://", "https://")):
            if entry.kind == "url":
                return target.startswith(entry.value)
            host = urlsplit(target).hostname or ""
        elif entry.kind == "url":
            return False

        try:
            ip = ipaddress.ip_address(host)
        except ValueError:
            ip = None

        if entry.kind in ("ip", "cidr"):
            return ip is not None and ip in entry.network  # type: ignore[operator]
        if ip is not None:
            return False
        name = _norm_host(host)
        if entry.kind == "domain":
            return name == entry.value
        if entry.kind == "wildcard":
            base = entry.value[2:]
            return name.endswith("." + base)
        return False

    def check(self, target: str) -> tuple[bool, str]:
        """Return (allowed, reason) for a target IP, hostname or URL."""
        target = target.strip()
        if not target:
            return False, "empty target"
        for entry in self.entries:
            if not entry.in_scope and self._matches(entry, target):
                return False, f"explicitly excluded by {entry.value}"
        for entry in self.entries:
            if entry.in_scope and self._matches(entry, target):
                return True, f"included by {entry.value}"
        return False, "not in the authorised scope"

    def is_allowed(self, target: str) -> bool:
        return self.check(target)[0]

    # -- networks (scan targets given as CIDR) ---------------------------------
    def check_network(self, network: str) -> tuple[bool, str, list[str]]:
        """Is every address of ``network`` in scope?

        Returns (allowed, reason, exclusions): a network is allowed when one in-scope
        ip/cidr entry contains it entirely; excluded entries that overlap it are
        returned so the scanner can be told to skip them (nmap ``--exclude``).
        A network that *is* inside an exclusion is refused.
        """
        try:
            net = ipaddress.ip_network(network, strict=False)
        except ValueError:
            return False, f"invalid network {network!r}", []
        container = None
        for entry in self.entries:
            if entry.in_scope and entry.kind in ("ip", "cidr") and entry.network.version == net.version \
                    and net.subnet_of(entry.network):  # type: ignore[arg-type]
                container = entry
                break
        if container is None:
            return False, "not entirely inside one in-scope range", []
        exclusions = []
        for entry in self.entries:
            if not entry.in_scope and entry.kind in ("ip", "cidr") and entry.network.version == net.version \
                    and entry.network.overlaps(net):  # type: ignore[arg-type]
                if net.subnet_of(entry.network):  # type: ignore[arg-type]
                    return False, f"explicitly excluded by {entry.value}", []
                exclusions.append(entry.value)
        return True, f"included by {container.value}", exclusions
