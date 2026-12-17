"""Live system information for the dashboard.

Every value here is read from the running system (psutil, /proc, /sys, systemctl,
apt). Nothing is simulated: if a source is unavailable the value is reported as
unknown together with the reason.
"""

from __future__ import annotations

import os
import platform
import shutil
import subprocess
import time
from dataclasses import dataclass, field
from pathlib import Path

import psutil

# Fixed argv only: no user input ever reaches these commands.
_TIMEOUT = 8


def _run(argv: list[str], timeout: int = _TIMEOUT) -> tuple[int, str]:
    if shutil.which(argv[0]) is None:
        return 127, ""
    try:
        proc = subprocess.run(argv, capture_output=True, text=True, timeout=timeout,
                              env={"LC_ALL": "C", "PATH": "/usr/sbin:/usr/bin:/sbin:/bin"})
    except (subprocess.TimeoutExpired, OSError):
        return 124, ""
    return proc.returncode, proc.stdout


@dataclass
class Status:
    """A tri-state status: True/False when known, None when it could not be determined."""
    ok: bool | None
    label: str
    detail: str = ""


@dataclass
class InterfaceInfo:
    name: str
    is_up: bool
    addresses: list[str]
    kind: str  # ethernet | wireless | loopback | vpn | bridge | virtual
    bytes_sent: int = 0
    bytes_recv: int = 0


@dataclass
class Snapshot:
    hostname: str
    os_name: str
    kernel: str
    uptime_s: float
    cpu_percent: float
    cpu_count: int
    load_avg: tuple[float, float, float]
    mem_total: int
    mem_used: int
    mem_percent: float
    swap_percent: float
    disks: list[tuple[str, int, int, float]]  # mountpoint, total, used, percent
    interfaces: list[InterfaceInfo]
    connections: dict[str, int]
    vpn: Status
    firewall: Status
    apparmor: Status
    failed_units: Status
    updates: Status
    warnings: list[str] = field(default_factory=list)
    collected_at: float = field(default_factory=time.time)


def os_pretty_name(root: Path = Path("/")) -> str:
    for candidate in (root / "etc/os-release", root / "usr/lib/os-release"):
        try:
            for line in candidate.read_text().splitlines():
                if line.startswith("PRETTY_NAME="):
                    return line.split("=", 1)[1].strip().strip('"')
        except OSError:
            continue
    return platform.system()


def _iface_kind(name: str) -> str:
    sys_net = Path("/sys/class/net") / name
    if name == "lo":
        return "loopback"
    try:
        uevent = (sys_net / "uevent").read_text()
    except OSError:
        uevent = ""
    if "DEVTYPE=wireguard" in uevent or name.startswith(("wg", "tun", "tap", "ppp")):
        return "vpn"
    if "DEVTYPE=wlan" in uevent or (sys_net / "wireless").exists():
        return "wireless"
    if "DEVTYPE=bridge" in uevent or (sys_net / "bridge").exists():
        return "bridge"
    if (sys_net / "device").exists():
        return "ethernet"
    return "virtual"


def interfaces() -> list[InterfaceInfo]:
    stats = psutil.net_if_stats()
    addrs = psutil.net_if_addrs()
    counters = psutil.net_io_counters(pernic=True)
    result = []
    for name in sorted(stats):
        fams = [a.address for a in addrs.get(name, []) if a.family.name in ("AF_INET", "AF_INET6")]
        io = counters.get(name)
        result.append(InterfaceInfo(
            name=name, is_up=stats[name].isup, addresses=fams, kind=_iface_kind(name),
            bytes_sent=io.bytes_sent if io else 0, bytes_recv=io.bytes_recv if io else 0,
        ))
    return result


def connection_summary() -> dict[str, int]:
    summary: dict[str, int] = {}
    try:
        for conn in psutil.net_connections(kind="inet"):
            summary[conn.status] = summary.get(conn.status, 0) + 1
    except (psutil.AccessDenied, PermissionError):
        summary["unavailable"] = -1
    return summary


def vpn_status(ifaces: list[InterfaceInfo]) -> Status:
    active = [i.name for i in ifaces if i.kind == "vpn" and i.is_up]
    rc, out = _run(["nmcli", "-t", "-f", "TYPE,NAME", "connection", "show", "--active"])
    if rc == 0:
        for line in out.splitlines():
            typ, _, name = line.partition(":")
            if typ in ("vpn", "wireguard") and name not in active:
                active.append(name)
    if active:
        return Status(True, "Connected", ", ".join(active))
    return Status(False, "Not connected", "no WireGuard/tun interface or NetworkManager VPN is active")


def systemd_state(unit: str) -> str:
    rc, out = _run(["systemctl", "is-active", unit])
    return out.strip() or ("unknown" if rc == 127 else "inactive")


def firewall_status() -> Status:
    """Service-level firewall state (reading the ruleset itself requires root; the helper does that)."""
    if shutil.which("systemctl") is None or not Path("/run/systemd/system").exists():
        return Status(None, "Unknown", "systemd is not running here")
    state = systemd_state("nftables.service")
    if state == "active":
        return Status(True, "Active", "nftables.service is active (default-deny inbound policy)")
    return Status(False, "Inactive", f"nftables.service is {state}")


def apparmor_status() -> Status:
    flag = Path("/sys/module/apparmor/parameters/enabled")
    try:
        enabled = flag.read_text().strip() == "Y"
    except OSError:
        return Status(None, "Unknown", "AppArmor is not available in this kernel")
    if not enabled:
        return Status(False, "Disabled", "kernel module present but disabled")
    profiles = Path("/sys/kernel/security/apparmor/profiles")
    detail = "enabled"
    try:
        lines = profiles.read_text().splitlines()
        enforce = sum(1 for p in lines if p.endswith("(enforce)"))
        detail = f"{enforce} profiles enforcing, {len(lines) - enforce} other"
    except OSError:
        detail = "enabled (profile list needs root)"
    return Status(True, "Enabled", detail)


def failed_units() -> Status:
    if not Path("/run/systemd/system").exists():
        return Status(None, "Unknown", "systemd is not running here")
    rc, out = _run(["systemctl", "--failed", "--no-legend", "--plain"])
    if rc not in (0, 1):
        return Status(None, "Unknown", "systemctl failed")
    units = [line.split()[0] for line in out.splitlines() if line.strip()]
    if units:
        return Status(False, f"{len(units)} failed", ", ".join(units[:5]))
    return Status(True, "All units OK")


SECURE_BOOT_VAR = "SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c"


def secure_boot_status(sys_root: Path = Path("/sys")) -> Status:
    """UEFI Secure Boot state from the (world-readable) SecureBoot EFI variable."""
    efi = sys_root / "firmware/efi"
    if not efi.is_dir():
        return Status(None, "Legacy BIOS", "booted without UEFI: Secure Boot does not apply")
    try:
        data = (efi / "efivars" / SECURE_BOOT_VAR).read_bytes()
    except FileNotFoundError:
        if (efi / "efivars").is_dir() and any((efi / "efivars").iterdir()):
            # UEFI 2.3.1+: firmware without Secure Boot support defines no SecureBoot variable.
            return Status(False, "Disabled", "UEFI firmware without Secure Boot support")
        return Status(None, "Unknown", "EFI variables are not available (efivarfs not mounted)")
    except OSError:
        return Status(None, "Unknown", "SecureBoot variable not readable")
    # efivarfs: 4 bytes of attributes, then the value (1 byte).
    if len(data) >= 5 and data[4] == 1:
        return Status(True, "Enabled", "UEFI Secure Boot is enforcing signed boot loaders and kernels")
    return Status(False, "Disabled", "UEFI firmware with Secure Boot off")


def is_live_session(run: Path = Path("/run")) -> bool:
    return (run / "live").is_dir()


UPDATE_STAMP = Path("/var/lib/apt/periodic/update-success-stamp")


def index_freshness(stamp: Path = UPDATE_STAMP, now: float | None = None) -> str:
    """When the package index was last refreshed successfully.

    The stamp is touched by apt after every successful update (NEXORIS hook and
    apt's periodic job). The index files are no measure: apt gives them the
    archive's Last-Modified time.
    """
    try:
        age = (now if now is not None else time.time()) - stamp.stat().st_mtime
    except OSError:
        return "index refresh time unknown"
    if age < 3600:
        return f"index refreshed {max(age, 0) / 60:.0f} min ago"
    if age < 2 * 86400:
        return f"index refreshed {age / 3600:.0f} h ago"
    return f"index refreshed {age / 86400:.0f} days ago"


def pending_updates() -> Status:
    """Upgradable packages according to the *cached* index (no root, no network)."""
    if shutil.which("apt") is None:
        return Status(None, "Unknown", "apt is not available")
    freshness = index_freshness()
    rc, out = _run(["apt", "list", "--upgradable"], timeout=30)
    if rc != 0:
        return Status(None, "Unknown", "apt list failed")
    pkgs = [line.split("/")[0] for line in out.splitlines() if "/" in line and "[upgradable" in line]
    security = sum(1 for line in out.splitlines() if "-security" in line)
    if not pkgs:
        return Status(True, "Up to date", freshness)
    return Status(False, f"{len(pkgs)} available", f"{security} from security; {freshness}")


def disks() -> list[tuple[str, int, int, float]]:
    result = []
    skip = ("squashfs", "tmpfs", "devtmpfs", "overlay", "iso9660")
    for part in psutil.disk_partitions(all=False):
        if part.fstype in skip or part.mountpoint.startswith(("/snap", "/run/live/medium")):
            continue
        try:
            usage = psutil.disk_usage(part.mountpoint)
        except OSError:
            continue
        result.append((part.mountpoint, usage.total, usage.used, usage.percent))
    if not result:  # live session: report the root overlay instead of nothing
        usage = psutil.disk_usage("/")
        result.append(("/", usage.total, usage.used, usage.percent))
    return result


def snapshot(include_slow: bool = True) -> Snapshot:
    """Collect one snapshot. Slow sources (apt) can be skipped for frequent refreshes."""
    vm = psutil.virtual_memory()
    ifaces = interfaces()
    snap = Snapshot(
        hostname=platform.node(),
        os_name=os_pretty_name(),
        kernel=platform.release(),
        uptime_s=time.time() - psutil.boot_time(),
        cpu_percent=psutil.cpu_percent(interval=0.3),
        cpu_count=psutil.cpu_count() or 0,
        load_avg=os.getloadavg(),
        mem_total=vm.total,
        mem_used=vm.total - vm.available,
        mem_percent=vm.percent,
        swap_percent=psutil.swap_memory().percent,
        disks=disks(),
        interfaces=ifaces,
        connections=connection_summary(),
        vpn=vpn_status(ifaces),
        firewall=firewall_status(),
        apparmor=apparmor_status(),
        failed_units=failed_units(),
        updates=pending_updates() if include_slow else Status(None, "Not checked"),
    )
    if snap.mem_percent > 90:
        snap.warnings.append(f"Memory usage at {snap.mem_percent:.0f}%")
    for mount, _total, _used, pct in snap.disks:
        if pct > 90:
            snap.warnings.append(f"{mount} is {pct:.0f}% full")
    if snap.firewall.ok is False:
        snap.warnings.append("Firewall is not active")
    if snap.apparmor.ok is False:
        snap.warnings.append("AppArmor is disabled")
    return snap


def human_bytes(n: float) -> str:
    for unit in ("B", "KiB", "MiB", "GiB", "TiB"):
        if abs(n) < 1024 or unit == "TiB":
            return f"{n:.1f} {unit}" if unit != "B" else f"{int(n)} B"
        n /= 1024
    return f"{n:.1f} TiB"


def human_duration(seconds: float) -> str:
    seconds = int(seconds)
    days, rem = divmod(seconds, 86400)
    hours, rem = divmod(rem, 3600)
    minutes = rem // 60
    if days:
        return f"{days}d {hours}h"
    if hours:
        return f"{hours}h {minutes}m"
    return f"{minutes}m"
