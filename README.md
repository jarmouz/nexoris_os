<p align="center"><img src="config/branding/logo/nexoris-wordmark.svg" alt="NEXORIS OS" width="520"></p>

# NEXORIS OS

**Master the Cyber Domain.** A Debian 13–based operating system for penetration testing, red teaming,
DFIR, OSINT and security research, with a native control plane and a security-first default install.

> Status: **Milestones 1–7 implemented** — bootable and installable Core, Offensive and Professional ISOs,
> VM images, NEXORIS branding, the Control Center with its tool manager and four workspaces, the isolated
> lab (Juice Shop, WebGoat, DVWA, an Active Directory training domain and a Metasploitable VM, all network
> isolated), the security hardening baseline (nftables, AppArmor, AIDE, Lynis, LUKS), and the release
> infrastructure: a **signed NEXORIS APT repository**, a shipped archive keyring, and **signed SHA256SUMS**.
> All results come from runs under QEMU emulation; real VMware/VirtualBox/hardware testing and public
> hosting of the archive are the remaining work before 1.0. See
> [ARCHITECTURE.md](documentation/architecture/ARCHITECTURE.md), [RELEASE.md](documentation/installation/RELEASE.md)
> and the [build report](documentation/installation/BUILD-REPORT.md) for what has been built and tested.

## Editions

NEXORIS OS is built from one tree in three editions. The edition decides only which catalog tools are
**preinstalled** — the desktop, Control Center, hardening and branding are identical. Tools Debian does not
package (Burp Suite, BloodHound CE, Caldera, Sliver, nuclei, …) are never baked in; install them on demand
from the Tool Manager, with checksum/signature verification, as containers, or as documented manual installs.

| Edition | Preinstalled tiers | Preinstalled tools | For |
|---|---|---|---|
| **Core** | core | 17 (19 pkgs) | Everyday use; add tools on demand from the Tool Manager |
| **Offensive** | core + optional | 38 (41 pkgs) | Pentest / Red Team with the common toolset preloaded |
| **Professional** | core + optional + advanced + hardware | 42 (45 pkgs) | The full Debian-packaged toolset, advanced and hardware tools included |

Counts are the Debian-packaged (`apt`) tools baked into each edition, out of **82** in the catalog. The
other 40 tools (containers, pipx, Go/Rust/Git builds, verified vendor releases) are installed on demand in
any edition and are never preinstalled.

Each release publishes, per edition, a hybrid BIOS+UEFI `*.hybrid.iso`, an `*.ova` (VMware/VirtualBox), a
`*.vdi` (VirtualBox) and a `*.packages` manifest. See [RELEASE.md](documentation/installation/RELEASE.md).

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
| Signed APT repository builder + verifier, archive keyring shipped in the image, signed `SHA256SUMS` | `scripts/release`, `config/apt` | done (Milestone 7; archive not yet hosted) |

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

## Verifying a download

A checksum proves a download is **intact**; the signature proves it is **authentic** (really from NEXORIS).
Always check the signature, not just the checksum. Each release directory contains `SHA256SUMS`,
`SHA256SUMS.gpg` (detached signature) and `nexoris-release-key.asc` (the public release key).

```sh
# One-time: import the release key, then confirm its fingerprint out of band
# (release notes / a second channel) before trusting it.
gpg --import nexoris-release-key.asc

# Verify the manifest signature, then every checksum, in one step:
scripts/release/sign_release.py --verify --dir . --keyring nexoris-release-key.asc
```

`--verify` exits non-zero if the signature is bad or any present artifact fails its checksum; artifacts
missing from your download are reported and skipped. The plain-tool equivalent:

```sh
gpg --verify SHA256SUMS.gpg SHA256SUMS      # must print "Good signature"
sha256sum --ignore-missing -c SHA256SUMS
```

> The **production** release key is held offline; development builds are signed with a throwaway key. The
> NEXORIS APT repository is verified the same way — against `/usr/share/keyrings/nexoris-archive-keyring.gpg`
> via `/etc/apt/sources.list.d/nexoris.sources`, which ships disabled until the archive is publicly hosted.
> See [RELEASE.md §3–4](documentation/installation/RELEASE.md).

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
