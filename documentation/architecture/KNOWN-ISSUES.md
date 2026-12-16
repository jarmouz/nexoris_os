# Known issues and limitations

Kept current with every milestone. "Planned" items have an owner phase in the roadmap.

## Platform

| # | Issue | Impact | Status |
|---|---|---|---|
| K1 | Debian 13 has no VirtualBox Guest Additions | no shared clipboard or drag-and-drop in VirtualBox; resize works with VMSVGA | documented workaround; optional GA install (Phase 9) |
| K2 | Out-of-tree kernel modules (VirtualBox GA, some Wi-Fi/GPU drivers) need MOK signing under Secure Boot | modules do not load until enrolled | documented |
| K3 | hashcat has no GPU inside VMware/VirtualBox | CPU-only cracking in VMs | inherent |
| K4 | Calamares uses `calamares-settings-debian` | the installer shows Debian branding and defaults | Phase 3 (NEXORIS Calamares branding) |
| K5 | Plymouth uses a stock Debian theme | boot splash is not NEXORIS-branded | Phase 3 |
| K7 | Boot menu entries keep live-build's generic labels ("Live system (amd64)"); the menu background, colours and console banner are NEXORIS | cosmetic | Phase 3 (custom `binary_grub_cfg`/syslinux templates) |
| K8 | No installer entry in the boot menu: installation is started from the live desktop (Calamares) | users must boot the live system to install | by design (debian-installer is disabled); documented in INSTALLATION.md |
| K9 | **AppArmor profiles are not loaded in the live session.** Debian's `apparmor.service` skips itself on the live overlay (`ConditionPathExists=!/run/live/overlay/work`); nftables and auditd do start | live session runs without AppArmor confinement; installed systems are expected to load profiles (installation not yet tested) | open — Phase 8: evaluate loading profiles on overlayfs; never weaken this silently |
| K6 | `ID=nexoris` in os-release may make vendor installers that check `ID=debian` refuse to run | rare third-party install failures | mitigated by `ID_LIKE=debian` and `DEBIAN_VERSION_CODENAME=trixie` |

## Control Center (Milestone 1)

| # | Issue | Status |
|---|---|---|
| C1 | Firewall card shows service state only; reading the ruleset needs the helper (`firewall-status`) and is not wired to the UI | Phase 8 |
| C2 | "Updates" counts upgrades known to the *cached* APT index; it does not refresh the index (that needs root) | by design; refresh button via helper in Phase 4 |
| C3 | `release` and `vendor` tools are manual (instructions shown) | Phase 5: signature-verified release installer |
| C4 | Multi-container services (Greenbone, BloodHound CE, Caldera, Timesketch) cannot be deployed from the UI | Phase 7 Lab/Service manager |
| C5 | Workspaces implement projects and scope; scans, findings UI, evidence UI and reports are not implemented yet (the database schema is) | Phase 6 |
| C6 | Install/remove of pipx/go/cargo/git tools runs as the user without a sandbox beyond the per-user venv/dir | Phase 8: AppArmor/bubblewrap confinement |
| C7 | No AppArmor profile for `nexoris-helper` or the Control Center yet | Phase 8 |
| C8 | Activity log is per user, not tamper-evident (the custody chain is) | Phase 8 |

## Build

| # | Issue | Status |
|---|---|---|
| B1 | ISO build is not bit-for-bit reproducible (mirror state, live-build timestamps); the NEXORIS `.deb`s are | Phase 9: snapshot.debian.org pinning |
| B2 | VMware/VirtualBox OVA production (Packer) is designed but not implemented | Phase 9 |
| B3 | Boot tests run under QEMU TCG when KVM is unavailable: slow, and timing-sensitive | acceptable for CI; use KVM runners for releases |
| B5 | The live-build `contrib` area pulls firmware *installer* packages (e.g. `firmware-b43-installer`) that download from third-party hosts at install time; builds behind an allow-listed proxy fail | `contrib` is excluded; a test enforces it |
| B6 | `boot_test.py serial` relies on journald forwarding to the serial console; under TCG the live system needs ~5–10 min to reach `graphical.target` | use KVM runners for routine CI |
| B7 | Under TCG, `plasma-ksplash.service` hits its 40 s start timeout (the desktop is not ready in time); the session still starts. ksplash was verified to load Breeze's splash with the NEXORIS global theme | re-check under KVM |
| B4 | VMware Workstation and VirtualBox have not been tested by the project yet | manual test cases in Phase 9 |
