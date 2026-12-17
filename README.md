<p align="center"><img src="config/branding/logo/nexoris-wordmark.svg" alt="NEXORIS OS" width="520"></p>

# NEXORIS OS

**Master the Cyber Domain.** A Debian 13–based operating system for penetration testing, red teaming,
DFIR, OSINT and security research, with a native control plane and a security-first default install.

> Status: **Milestones 1–5 implemented**: bootable and installable Core and Offensive ISOs, VM images,
> NEXORIS branding, the Control Center with its tool manager, the four workspaces and the isolated lab
> (Juice Shop, WebGoat, DVWA, an Active Directory training domain, and a Metasploitable VM, all network
> isolated). Full hardening and the release infrastructure are next. See
> [ARCHITECTURE.md](documentation/architecture/ARCHITECTURE.md) and the
> [build report](documentation/installation/BUILD-REPORT.md) for what has been built and tested.

## What is in this repository

| Component | Path | State |
|---|---|---|
| NEXORIS Control Center (PySide6): live dashboard, Security Tool Manager, Pentest/Red Team/DFIR/OSINT workspaces (scope-enforced scans, findings with CVSS 3.1, evidence and chain of custody, ATT&CK campaigns, DFIR analysis and timeline, OSINT collection, PDF reports), Learning Center | `applications/nexoris-control-center` | working, tested |
| Privileged helper + polkit policy (catalog allow-listed `apt`, audit-logged) | `applications/nexoris-control-center/helper` | working, security-tested |
| Tool catalog: 82 tools, 9 categories, verified against Debian 13 | `tools/catalog` | done |
| Branding: logo, wallpaper, KDE colours, Konsole, SDDM, GRUB | `config/branding` | Milestone 1 set |
| Security baseline: nftables, sysctl, auditd, SSH, unattended upgrades | `config/security` | done |
| Terminal: zsh environment, banner, tmux, session recording | `config/system/terminal` | done |
| Debian packages (`nexoris-*`), reproducible | `scripts/packaging` | done |
| live-build tree, ISO profiles (Core/Offensive/Professional), build + validation scripts | `build/live-build`, `scripts/build`, `scripts/validation` | done |
| VM images (OVA, VDI) | `scripts/vm` | done (Milestone 2) |
| Isolated lab (Podman/QEMU, network-isolated) | `containers/lab`, `scripts/lab` | done (Milestone 5) |
| Signed package repository and releases | — | Phase 9 |

## Quick start (development)

```sh
# Run the Control Center from a checkout (Debian 13: apt install python3-pyside6.qtwidgets python3-psutil
#   python3-yaml python3-jsonschema python3-defusedxml python3-dnspython qt6-svg-plugins fonts-dejavu-core)
cd applications/nexoris-control-center
python3 -m nexoris_cc

# Run the test suites
python3 -m pytest            # from the repository root

# Check every Debian package name against the trixie archive
scripts/validation/verify_debian_packages.py
```

## Building an ISO

On a Debian 13 host:

```sh
sudo scripts/installation/install-build-deps.sh
sudo scripts/build/build-iso.sh core            # or: offensive | professional
scripts/validation/validate-iso.sh build/dist/iso/nexoris-core-1.0-amd64.hybrid.iso
scripts/validation/boot_test.py build/dist/iso/nexoris-core-1.0-amd64.hybrid.iso uefi-sb
```

See [documentation/installation/BUILDING.md](documentation/installation/BUILDING.md).

## Principles

* **Debian first.** Debian's signed kernel, bootloaders and packages, unmodified. NEXORIS adds packages and drop-ins.
* **Nothing offensive by default.** Offensive tools are installed on demand, after an authorisation acknowledgement.
* **One privileged entry point**, validated against a root-owned allow-list and audit-logged.
* **Real data only.** The dashboard measures; it never simulates.

## Responsible use

NEXORIS OS contains tools that can disrupt or compromise computer systems. Use them only on systems you
own or have **written authorisation** to test, or inside the isolated lab. The workspaces record
authorisation and enforce scope to help you stay within it; they do not replace a contract.

## Licence

NEXORIS OS's own code is GPL-3.0-or-later ([LICENSE](LICENSE)); artwork in `config/branding` is CC-BY-SA-4.0.
Bundled and installable third-party software keeps its own licence; see the
[tool matrix](documentation/architecture/TOOL-MATRIX.md).
