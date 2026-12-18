# NEXORIS OS — System Architecture (Phase 1)

*NEXORIS OS — Master the Cyber Domain.*

| | |
|---|---|
| Status | Phase 1 complete; Milestone 1 implemented (see section 15) |
| Base | Debian 13 "trixie" (13.8 at time of writing), amd64, Linux 6.12 LTS, systemd, KDE Plasma 6.3 |
| Verified against | Debian 13.8 Packages and Contents indexes dated 2026-11-21 |

This document is the reference for how NEXORIS OS is put together. Everything it states about
Debian packages was checked against the real trixie archive by
`scripts/validation/verify_debian_packages.py`. It marks clearly what is implemented and what is planned.

---

## 1. System architecture

NEXORIS OS is a **Debian derivative**, not a Debian fork. It ships Debian's own kernel, bootloaders
(signed shim and GRUB), libraries and desktop unmodified, and adds a thin layer of NEXORIS packages
on top. The guiding rule is *"do not compromise the Debian foundation for visual customisation"*.
Every NEXORIS change is a `.deb` package, a configuration drop-in, or a live-build hook, so
Debian security updates keep flowing without merge work.

```
┌──────────────────────────────────────────────────────────────────────────────┐
│ L5  Workspaces & labs   Pentest · Red Team · DFIR · OSINT · isolated container lab │
├──────────────────────────────────────────────────────────────────────────────┤
│ L4  NEXORIS apps        Control Center (PySide6) · nexoris-scope CLI · terminal env   │
├──────────────────────────────────────────────────────────────────────────────┤
│ L3  Privilege boundary  polkit ─► nexoris-helper (root, allow-listed actions only)    │
├──────────────────────────────────────────────────────────────────────────────┤
│ L2  NEXORIS packages    nexoris-control-center · -branding · -hardening · -terminal   │
├──────────────────────────────────────────────────────────────────────────────┤
│ L1  Debian 13           KDE Plasma 6 · systemd · APT · nftables · AppArmor · auditd    │
├──────────────────────────────────────────────────────────────────────────────┤
│ L0  Boot & hardware     shim-signed → GRUB (UEFI) / ISOLINUX (BIOS) · Linux 6.12 LTS   │
└──────────────────────────────────────────────────────────────────────────────┘
```

| Layer | Owner | Update channel |
|---|---|---|
| L0–L1 | Debian | `deb.debian.org` + `security.debian.org` (unattended security updates) |
| L2 | NEXORIS | NEXORIS APT repository (Phase 9; signed, see §11.6) |
| L3–L4 | NEXORIS | shipped inside L2 packages |
| L5 tools | upstream projects | Debian packages first, then per-user pipx/go/cargo/git, then OCI images |

### 1.1 Design principles

1. **Debian first.** A tool is installed from Debian main if Debian packages it (42 of 82 catalog tools).
   Otherwise it is installed per user (pipx, go, cargo, git), never into `/usr` with `sudo pip`.
2. **Nothing offensive by default.** The Core ISO contains only passive/defensive tools.
   Offensive tools are installed on demand with an explicit authorisation acknowledgement.
3. **One privileged entry point.** The GUI never runs as root. The only root code path is
   `nexoris-helper`, reached through polkit, which validates every argument against the root-owned catalog.
4. **Data, not code, describes tools.** `tools/catalog/*.yaml` is the single source of truth for the
   Tool Manager, the helper's allow-list, the ISO package lists and the compatibility matrix.
5. **Measured, not simulated.** Every dashboard value comes from the running system. When a value
   cannot be measured, it is shown as "Unknown" with the reason.

---

## 2. Technical architecture diagram

```mermaid
flowchart TB
    subgraph User["User session (unprivileged)"]
        CC["NEXORIS Control Center<br/>PySide6"]
        CLI["nexoris-scope CLI<br/>zsh environment"]
        DB[("SQLite<br/>~/.local/share/nexoris/nexoris.db<br/>mode 0600")]
        UT["Per-user tools<br/>pipx · go · cargo · git<br/>rootless Podman images"]
        CC --> DB
        CLI --> DB
        CC -- "QProcess argv, no shell" --> UT
    end

    subgraph Priv["Privilege boundary"]
        PK["polkit<br/>org.nexoris.helper.run<br/>auth_admin_keep"]
        H["nexoris-helper (root)<br/>python3 -I · allow-list · journald audit"]
        CAT[("Root-owned catalog<br/>/usr/share/nexoris/catalog")]
        PK --> H
        H -- "validates against" --> CAT
    end

    subgraph Sys["Debian 13 system"]
        APT["apt-get"]
        NFT["nftables<br/>default-deny inbound"]
        AA["AppArmor"]
        AUD["auditd"]
        SD["systemd"]
    end

    CC -- "pkexec nexoris-helper apt-install PKG" --> PK
    CC -- "reads catalog" --> CAT
    H --> APT
    H -- "read-only status" --> NFT
    H -- "read-only status" --> AA
    CC -- "psutil · /proc · /sys · systemctl is-active" --> SD
    AUD -. "watches helper, catalog, sudoers" .-> H
```

Data flow of a tool installation:

```mermaid
sequenceDiagram
    actor U as User
    participant CC as Control Center
    participant PK as polkit
    participant H as nexoris-helper (root)
    participant A as apt-get
    U->>CC: Install "Wireshark"
    CC->>CC: risk = passive → no warning (intrusive/exploit → authorisation dialog, logged)
    CC->>PK: pkexec /usr/libexec/nexoris/nexoris-helper apt-install wireshark
    PK->>U: admin password (sudo group)
    PK->>H: run as root, PKEXEC_UID=1000
    H->>H: regex check · package ∈ catalog allow-list · ≤32 packages
    H->>A: apt-get install -y -- wireshark (clean env, no stdin)
    A-->>H: exit code
    H-->>CC: exit code (journald: uid, action, packages, result)
    CC->>CC: activity_log row · re-scan installed status
```

---

## 3. Debian 13 package selection

All names below were verified against the trixie archive (`scripts/validation/verify_debian_packages.py`
reports 115 list entries plus 45 catalog packages, 0 problems). The lists live in
`build/live-build/config/package-lists/`.

| List | Purpose | Key packages |
|---|---|---|
| `10-base` | live system & CLI basics | `live-boot`, `live-config`, `live-config-systemd`, `sudo`, `network-manager`, `chrony`, `bind9-dnsutils`, `efibootmgr` |
| `20-desktop` | KDE Plasma 6.3 | `kde-plasma-desktop`, `sddm`, `sddm-theme-breeze`, `plasma-nm`, `plasma-pa`, `konsole`, `dolphin`, `kate`, `okular`, `kde-spectacle`, `firefox-esr`, `fonts-inter`, `fonts-jetbrains-mono`, `plymouth`, `keepassxc` |
| `30-security-baseline` | hardening | `nftables`, `apparmor`, `apparmor-profiles(-extra)`, `auditd`, `unattended-upgrades`, `needrestart`, `debsums`, `cryptsetup(-initramfs)`, `libpam-pwquality`, `polkitd`, `pkexec`, `wireguard-tools`, `openvpn` |
| `40-terminal-devel` | NEXORIS terminal | `zsh`, `zsh-autosuggestions`, `zsh-syntax-highlighting`, `tmux`, `git`, `python3-venv`, `pipx`, `golang-go` (1.24), `rustc`/`cargo` (1.85), `fzf`, `ripgrep`, `bat`, `jq`, `fastfetch` |
| `50-containers` | lab runtimes | `podman`, `buildah`, `uidmap`, `passt`, `docker.io`, `docker-cli`, `docker-compose` (v2) |
| `60-virtualization-guest` | VM integration | `open-vm-tools`, `open-vm-tools-desktop`, `spice-vdagent`, `qemu-guest-agent` |
| `70-installer` | installation | `calamares` 3.3.14, `calamares-settings-debian`, `grub-efi-amd64-signed`, `shim-signed`, `grub-pc-bin` |
| `80-tools` | generated per profile | from the catalog: Core 19, Offensive 40, Professional 44 packages |
| `90-nexoris` | NEXORIS layer | the four `nexoris-*` packages built from this repository |

Control Center runtime dependencies all come from Debian: `python3-pyside6.qtwidgets` (6.8.2),
`python3-psutil` (7.0), `python3-yaml`, `python3-jsonschema`. No PyPI packages are installed system-wide.

Facts that shaped the selection (verified):

* Debian 13 does **not** ship `virtualbox-guest-utils` (VirtualBox lives in contrib, unstable only); see §10.
* `spectacle` is packaged as `kde-spectacle`; `neofetch` is gone (replaced by `fastfetch`).
* In trixie the Docker CLI is a separate package (`docker-cli`); `docker.io` ships only the daemon.
* `polkitd` and `pkexec` are separate packages.

---

## 4. Cybersecurity tool compatibility matrix

The full, generated matrix is in **[TOOL-MATRIX.md](TOOL-MATRIX.md)** (82 tools, 9 categories, with
tier, risk, install method, Debian package, ISO inclusion, licence and maintenance status).

Summary of what the verification against Debian 13 found:

| Finding | Tools | Consequence |
|---|---|---|
| Packaged in Debian 13 main | nmap, masscan, recon-ng, dnsrecon, whatweb, assetfinder, sqlmap, gobuster, dirsearch, ffuf, testssl.sh, Wireshark/tshark, tcpdump, Ettercap, bettercap, netcat, socat, OpenSSL, Aircrack-ng, Lynis, Impacket (library), Sleuth Kit, YARA, ClamAV, Plaso, Binwalk, Foremost, ExifTool, John, hashcat, Hydra, CeWL, crunch, Docker, Podman, kubectl, ldap-utils, Samba clients | `apt` via the helper; eligible for ISO profiles |
| **Not** in Debian 13 | Amass, Subfinder, theHarvester, SpiderFoot, httpx, Katana, ZAP, **Nikto**, **Wapiti**, feroxbuster, Nuclei, WPScan, **Responder**, Greenbone, **Trivy**, Grype, Checkov, Semgrep, **Metasploit**, NetExec, BloodHound CE, Caldera, Sliver, Havoc, Kerbrute, Certipy, Volatility 3, Velociraptor, Timesketch, SecLists, Prowler, ScoutSuite, Pacu, kube-bench, enum4linux-ng | per-user pipx/go/cargo/git, OCI image, or signed upstream release |
| Name traps | `python3-certipy` is an unrelated project; the `autopsy` package is the legacy 2.x web UI; the `httpx` CLI from `python3-httpx` collides with ProjectDiscovery httpx; Plaso's commands are `plaso-*` and ship in `python3-plaso`; Debian's John is core 1.9.0, not jumbo | encoded in the catalog and covered by tests |
| Stale upstream | Kerbrute (no release since 2020), SpiderFoot (last release 2022), assetfinder, Foremost, hashdeep, crunch | flagged `maintenance: stale`; maintained alternatives noted |
| Proprietary / restricted | Burp Suite Community (PortSwigger EULA), WPScan (non-commercial licence) | never redistributed; the user downloads and accepts the terms |
| Needs hardware | Aircrack-ng (monitor-mode adapter, USB passthrough in VMs), hashcat (GPU; CPU-only PoCL inside VMs) | tier `hardware` |
| Needs services | Greenbone (≈4 GB RAM, feed sync), BloodHound CE (Postgres + Neo4j), Caldera, Velociraptor, Timesketch (≥8 GB RAM) | tier `service`; the bundled labs (Juice Shop, WebGoat, DVWA, AD domain) ship in M5; these larger stacks are a later Lab/Service-manager addition, bound to 127.0.0.1 |

---

## 5. GUI wireframes

The wireframes below were implemented in Milestone 1; screenshots of the running application are in
`documentation/user-guide/screenshots/`.

**Shell layout (all pages)**

```
┌───────────────┬──────────────────────────────────────────────────────────────┐
│   NEXORIS     │  Page title                                    [page actions]│
│ CONTROL CENTER│  one-line explanation of the page                            │
│               │ ┌──────────────────────────────────────────────────────────┐ │
│ ▌Dashboard    │ │                                                          │ │
│  Tool Manager │ │                   page content                           │ │
│  Pentest      │ │                                                          │ │
│  Red Team     │ │                                                          │ │
│  DFIR         │ │                                                          │ │
│  OSINT        │ └──────────────────────────────────────────────────────────┘ │
│  Learning     │                                                              │
│ v0.1.0 · …    │                                                              │
└───────────────┴──────────────────────────────────────────────────────────────┘
```

**Dashboard**

```
host · OS · kernel · uptime
┌ CPU ─────────┐┌ MEMORY ──────┐┌ STORAGE ─────┐┌ NETWORK ─────┐
│ 12%  ▓▓░░░░  ││ 41%  ▓▓▓▓░░  ││ 63%  ▓▓▓▓▓░  ││ 2 up         │
│ 8 CPUs·load  ││ 6.5/16 GiB   ││ /: 51/80 GiB ││ rx · tx      │
└──────────────┘└──────────────┘└──────────────┘└──────────────┘
┌ FIREWALL ┐┌ APPARMOR ┐┌ VPN ──────┐┌ UPDATES ───┐┌ SYSTEM HEALTH ┐
│ ● Active ││ ● Enabled││ ● wg0     ││ ● 3 avail. ││ ● Healthy     │
└──────────┘└──────────┘└───────────┘└────────────┘└───────────────┘
┌ NETWORK INTERFACES ─────────────────────┐┌ INSTALLED SECURITY TOOLS ┐
│ name │ type │ state │ addresses         ││ 23 / 82   per category   │
│ …                                       │├ RECENT ACTIVITY ─────────┤
│ Active connections: n established …     ││ ts  action  target       │
└─────────────────────────────────────────┘└──────────────────────────┘
```

**Tool Manager**

```
[search………………………………………………] [tier ▾] [Re-scan installed]
┌ categories ┐┌ ☆ │ Tool │ Tier │ Risk │ Install │ Status ┐┌ details ─────────────┐
│ All tools  ││ ★ │ Nmap │ core │active│ apt     │ Inst.  ││ name, description    │
│ ★ Favorites││ ☆ │ …                                     ││ ⚠ authorised use     │
│ Installed  ││                                           ││ category, licence,   │
│ AD Security││                                           ││ provenance, command  │
│ Cloud …    ││                                           │├──────────────────────┤
│ …          ││                                           ││[Install][Update][Rm] │
│            ││                                           ││ console output …     │
└────────────┘└───────────────────────────────────────────┘└──────────────────────┘
```

**Workspace (Pentest / Red Team / DFIR / OSINT)**

```
┌ [New project] ┐┌ PROJECT ─────────────────────────────────────────────────┐
│ ACME Q1       ││ name · client · status · window · authorisation ref/by   │
│ client·status │└──────────────────────────────────────────────────────────┘
│ …             │┌ AUTHORISED SCOPE ────────────────────────────────────────┐
│               ││ [IP/CIDR/domain/*.wildcard/URL…] (•) In ( ) Exclude [Add]│
│               ││ IN  │ cidr     │ 203.0.113.0/24 │                         │
│               ││ OUT │ ip       │ 203.0.113.250  │ production DB           │
│               ││ [Check a target…]                               [Check]   │
│               ││ OUT OF SCOPE — 203.0.113.250: explicitly excluded         │
└───────────────┘└──────────────────────────────────────────────────────────┘
```

---

## 6. Navigation structure

```
NEXORIS Control Center
├── Dashboard ............ live metrics, security posture, interfaces, tools, activity     [M1 ✔]
├── Tool Manager ......... categories · favorites · installed · search · tier filter        [M1 ✔]
│   └── tool detail ...... provenance, licence, command preview, install/update/remove, docs
├── Pentest .............. projects · scope · target check                                 [M1 ✔]
│   ├── Assets & services (Nmap XML / nuclei / WhatWeb import) ........................ [M4 ✔]
│   ├── Scan profiles (scope-enforced, unprivileged launches) ......................... [M4 ✔]
│   ├── Findings (CVSS 3.1) · Evidence · PDF report .................................. [M4 ✔]
├── Red Team ............. projects · scope                                                [M1 ✔]
│   ├── Rules of Engagement · ATT&CK planner · campaigns · Navigator layer ............ [M4 ✔]
│   └── Atomic Red Team plan export · Caldera operation import ........................ [M4 ✔]
├── DFIR ................. cases                                                          [M1 ✔]
│   ├── Evidence intake (hashing, read-only copy) · chain of custody .................. [M4 ✔]
│   └── Timeline · Sleuth Kit / Volatility 3 / ExifTool launchers ..................... [M4 ✔]
├── OSINT ................ investigations · scope                                        [M1 ✔]
│   └── DNS / CT / subfinder collectors · evidence export ............................. [M4 ✔]
├── Lab .................. container lab, snapshots, reset, isolation self-test ...... [done, M5]
├── Learning Center ...... guides, exercises, offline ATT&CK KB, OWASP, references, tool docs [M4 ✔]
└── Settings ............. updates policy, firewall exceptions, privacy .............. [Phase 8]
```

---

## 7. Database schema

Per-user SQLite database at `$XDG_DATA_HOME/nexoris/nexoris.db` (file mode 0600, WAL, foreign keys on).
Migrations are numbered and tracked with `PRAGMA user_version` (`nexoris_cc/db.py`). The full schema is
implemented and tested in Milestone 1; migration 2 (Milestone 4) adds scan run status, evidence kinds and
stored copies, finding de-duplication keys, campaign technique details, timeline event kinds, OSINT scope
flags and the reports table.

```mermaid
erDiagram
    projects ||--o{ scope_entries : "authorises"
    projects ||--o{ rules_of_engagement : "bound by"
    projects ||--o{ assets : contains
    assets ||--o{ services : exposes
    projects ||--o{ scan_runs : records
    projects ||--o{ findings : has
    assets |o--o{ findings : "affected"
    scan_runs |o--o{ findings : "produced"
    projects ||--o{ evidence : stores
    findings |o--o{ evidence : supports
    evidence ||--o{ custody_events : "hash-chained"
    projects ||--o{ timeline_events : "DFIR timeline"
    projects ||--o{ campaigns : "red team"
    campaigns ||--o{ campaign_techniques : "ATT&CK"
    projects ||--o{ osint_results : collects
    projects |o--o{ activity_log : "audit trail"

    projects { int id PK; text uuid; text name; text kind "pentest|redteam|dfir|osint"; text status; text authorization_ref; text authorized_by; text start_date; text end_date }
    scope_entries { int id PK; int project_id FK; text kind "ip|cidr|domain|wildcard|url"; text value; int in_scope; text note }
    rules_of_engagement { int id PK; int project_id FK; text document_path; text document_sha256; text valid_from; text valid_to; text emergency_contact }
    assets { int id PK; int project_id FK; text kind; text value; text hostname; text os }
    services { int id PK; int asset_id FK; int port; text protocol; text product; text version }
    scan_runs { int id PK; int project_id FK; text tool_id; text profile; text argv_json; text targets_json; int exit_code; text output_sha256 }
    findings { int id PK; int project_id FK; text title; text severity; real cvss_score; text status; text attack_ids_json }
    evidence { int id PK; int project_id FK; text label; text path; text sha256; int size_bytes; text collected_by }
    custody_events { int id PK; int evidence_id FK; text action; text actor; text at; text prev_hash; text entry_hash }
    campaign_techniques { int id PK; int campaign_id FK; text attack_id "T####(.###)"; text tactic; text status }
    activity_log { int id PK; text ts; text actor; text action; text target; text outcome; text detail_json }
```

Integrity features:

* **Chain of custody** — each `custody_events` row stores `sha256(prev_hash, evidence_id, action, actor,
  location, note, at)`. `verify_custody_chain()` detects edited, re-ordered or deleted entries; tests
  prove both cases. (This detects tampering; it does not prevent it. Phase 8 adds signing the chain head
  with a user key.)
* **Evidence hashing** — files are SHA-256 hashed on intake; `verify_evidence_file()` re-hashes on demand.
* **CHECK constraints** encode the domain: severity levels, ATT&CK ID shape, port range, CVSS 0–10.

---

## 8. Git repository structure

The structure follows the specification with three justified changes:

1. Tools are described in **one catalog** (`tools/catalog/<category>.yaml`) instead of directories per
   category. A single data source feeds the GUI, the helper allow-list, ISO profiles and docs.
2. The workspaces are **pages of the Control Center** (`nexoris_cc/ui/workspace.py`), not separate
   applications. They share one database, one privilege boundary and one design system.
3. `scripts/` gained `build/`, `packaging/` and `docs/` subdirectories for the build pipeline.

```
nexoris-os/
├── applications/nexoris-control-center/
│   ├── nexoris_cc/              # app package: catalog, scope, db, sysinfo, toolstatus, actions, scope_cli
│   │   └── ui/                  # theme, widgets, main_window, dashboard, tools, workspace, learning
│   ├── helper/nexoris-helper    # the only privileged component
│   ├── data/                    # polkit policy, .desktop entry
│   └── tests/                   # unit, security and offscreen GUI tests
├── build/
│   ├── live-build/              # auto/, config/package-lists, hooks, includes, profiles.yaml
│   └── vm/                      # export_vm.py: installed disk → generalized OVA / VDI
├── config/
│   ├── branding/                # logo, wallpaper, KDE colours, Konsole, SDDM, GRUB
│   ├── security/                # nftables, sysctl, ssh, audit, apt, modprobe, pwquality
│   └── system/                  # terminal (zsh, banner, tmux), os-release
├── tools/catalog/               # the tool catalog (9 YAML files, JSON-Schema validated)
├── scripts/
│   ├── build/                   # build-iso.sh, gen_tool_lists.py
│   ├── packaging/               # build_debs.py (reproducible dpkg-deb builds)
│   ├── validation/              # validate-iso.sh, verify_debian_packages.py
│   ├── installation/            # install-build-deps.sh
│   └── docs/                    # gen_tool_matrix.py
├── containers/lab/              # isolated lab definitions + build contexts (M5)
├── documentation/               # architecture/, installation/, administration/, user-guide/
├── tests/                       # build/, security/ (repository-level checks)
├── README.md  LICENSE  CONTRIBUTING.md  pytest.ini
```

---

## 9. ISO build strategy

**Tooling:** Debian `live-build` 20250505 (the trixie version) on a Debian 13 build host;
`scripts/installation/install-build-deps.sh` installs everything.

**Pipeline** (`scripts/build/build-iso.sh <profile>`):

1. Build the four NEXORIS `.deb`s with `build_debs.py` (dpkg-deb, root:root, mtimes clamped to
   `SOURCE_DATE_EPOCH`; byte-for-byte reproducibility is tested).
2. Create a fresh work tree from `build/live-build/`, copy the `.deb`s into `config/packages.chroot/`
   (live-build turns them into a local repository) and generate `80-tools.list.chroot` from the catalog.
3. `lb config` (via `auto/config`): trixie, `main non-free-firmware` (no contrib: its firmware *installer* packages download blobs from third-party hosts at build time), security and updates
   suites, `iso-hybrid`, bootloaders `syslinux,grub-efi`, `--uefi-secure-boot enable`, firmware in
   chroot and binary, no debian-installer (Calamares instead), SHA-256 checksums.
4. Staged build: `lb bootstrap` → `lb chroot` (packages, hooks) → `lb binary` (squashfs, bootloaders,
   ISO). Each stage must succeed; logs per stage.
5. Hooks: `0500` service defaults (nftables/AppArmor/auditd on, Docker/SSH/freshclam off),
   `0510` zsh as default shell (adduser, useradd, Calamares), `0900` **build-time assertions** (Control
   Center installed, helper root-owned, catalog not writable, os-release applied, no SSH server).
6. `validate-iso.sh`: BIOS + UEFI El Torito entries, hybrid MBR, Microsoft-signed shim in `efi.img`,
   NEXORIS components and identity inside the squashfs, absence of build artefacts, half-installed
   packages, SHA-256.

**Profiles** (`build/live-build/profiles.yaml`):

| ISO | Contents | Catalog packages |
|---|---|---|
| Core | desktop, Control Center, hardening, containers, passive/defensive tools | 19 |
| Offensive | Core + core/optional assessment tools packaged in Debian | 40 |
| Professional | everything packaged in Debian, incl. advanced and hardware tools | 44 |

Non-Debian tools are never baked into an ISO: they change faster than the release cadence, and baking
them in would put unpinned third-party code into a signed image.

**Live and persistence:** `live-boot` supports persistence on a partition labelled `persistence`
containing `persistence.conf` (`/ union`). Documented in `documentation/installation/`.

**Corporate proxies:** `NEXORIS_BUILD_CA` injects a CA bundle into the build chroot only. It is excluded
from the squashfs through `config/rootfs/excludes`, the build `apt.conf` is removed by live-build's
deconfigure step, and `validate-iso.sh` fails the build if either leaks.

**Release signing (Phase 9):** `SHA256SUMS` signed with the NEXORIS release key (offline primary key,
signing subkey on a hardware token).

---

## 10. VMware and VirtualBox compatibility strategy

| Concern | VMware Workstation Pro | VirtualBox 7.x |
|---|---|---|
| Guest tools | `open-vm-tools` + `open-vm-tools-desktop` (Debian main) | No Guest Additions in Debian 13. In-kernel `vboxguest`, `vboxsf`, `vboxvideo`; display resize through the **VMSVGA** adapter (`vmwgfx`) |
| Clipboard / drag & drop | open-vm-tools-desktop | Requires Oracle Guest Additions: optional post-install step from the Guest Additions ISO (GPLv2). Builds DKMS modules, which must be MOK-signed if Secure Boot is on |
| Firmware | EFI (default) + BIOS | EFI and BIOS (EFI recommended) |
| Secure Boot | Supported (Debian shim/GRUB/kernel are Microsoft-signed) | Supported in VirtualBox 7 with EFI + Secure Boot |
| Disk / NIC | NVMe or SCSI (pvscsi), vmxnet3 | SATA (AHCI) or NVMe, virtio-net or Intel PRO/1000 |
| Image format | OVF/OVA (VMDK, streamOptimized) | OVA (VMDK) and VDI |
| 3D | `vmwgfx` with 3D on | VMSVGA, 3D off by default (Plasma works with software rendering) |

**Build method (implemented in Milestone 2):** no hypervisor-specific builder is needed.
`install_test.py` installs the ISO in QEMU through the real installer (keyboard-driven, the same path a
user takes), `inspect_installed_disk.py` audits the result, and `scripts/vm/export_vm.py` generalizes a
copy (new machine ID at first boot, VM account `nexoris`, hostname `nexoris-vm`, logs removed) and
converts it with `qemu-img`:

* `nexoris-<profile>-<ver>.ova`: OVF 1.0, streamOptimized VMDK, SHA-256 manifest; EFI firmware,
  SATA/AHCI and Intel e1000 on NAT, which VMware Workstation and VirtualBox both import without drivers;
* `nexoris-<profile>-<ver>.vdi` + `-virtualbox.sh` (`VBoxManage`: EFI, VMSVGA, NAT).

The installed disk's ESP carries shim as `EFI/BOOT/BOOTX64.EFI`, so an imported VM with empty NVRAM boots
with Secure Boot on. Packer was dropped: it would have duplicated the installer automation and needs the
hypervisors on the build host.

**Lab networking defaults in VMs:** one NAT adapter (internet), optional host-only adapter for attacking
other lab VMs (e.g. Metasploitable). Bridged networking is never a default.

**Testing:** QEMU/OVMF (UEFI + Secure Boot vars) and SeaBIOS boot tests run in CI. VMware and
VirtualBox runs need those hypervisors and are tracked as manual test cases (`tests/virtualization/`).

---

## 11. Security architecture

### 11.1 Accounts and privilege
* Installer-created daily user is **not root**; root login disabled; admin via `sudo` group membership.
* `docker` group membership (root-equivalent) is **not** granted; rootless Podman is the lab default.
* Wireshark capture rights come from the `wireshark` group (dumpcap capabilities), never root GUIs.
* Password quality: `pwquality` minlen 12, three character classes, dictionary check, enforced for root.

### 11.2 GUI ↔ system boundary (implemented)
* The Control Center runs unprivileged. Privileged work goes through `pkexec` to
  `/usr/libexec/nexoris/nexoris-helper`, polkit action `org.nexoris.helper.run`
  (`auth_admin_keep`; `allow_any`/`allow_inactive` = no).
* The helper:
  * runs with `python3 -I` (no user site-packages, no `PYTHON*` environment);
  * accepts six fixed actions; never a shell and never free-form commands;
  * accepts package names only if they match the Debian name regex **and** appear in the catalog,
    read from root-owned files (it refuses to trust a group- or world-writable catalog);
  * runs `apt-get` with a clean environment, `--` separator and no stdin;
  * simulates removals first and refuses any that would remove protected packages (`sudo`, `systemd`,
    the desktop, kernels, bootloaders, `nexoris-*`…) or more than 25 extra packages;
  * logs every accepted **and refused** request to journald (`LOG_AUTHPRIV`) with the caller's UID.
* Non-root installs (pipx, go, cargo, git, podman) are built as argv lists from catalog data only.
  User-typed text never reaches a command line. Scope entries are parsed and normalised, never interpolated.

### 11.3 Network
* nftables `inet nexoris` table: **default-deny inbound and forward**, stateful, anti-spoofing, rate-limited
  ICMP/ICMPv6, logging of drops (rate-limited). Outbound allowed.
* The ruleset replaces only its own table (`delete table inet nexoris`), so Docker/Podman/libvirt tables
  survive reloads.
* Lab bridge `nxlab0` may talk only to itself: forwarding into or out of it is dropped.
* No listening services by default: SSH server not installed; Docker, containerd, freshclam disabled.
  Hardened `sshd_config.d` is pre-staged for administrators who choose to install SSH.
* Kernel network hardening (`sysctl`): no redirects, no source routing, `rp_filter` loose, SYN cookies,
  martian logging. IP forwarding stays off unless the lab manager enables it per interface.

### 11.4 Host hardening
* AppArmor enabled (`apparmor=1 security=apparmor` on the kernel command line, `apparmor-profiles(-extra)`).
  Debian does not load the profiles on a live overlay, so the **live session** runs unconfined; installed
  systems load them at boot via `apparmor.service` (KNOWN-ISSUES K9).
* **Helper AppArmor profile (M6):** a dedicated profile for `/usr/libexec/nexoris/nexoris-helper`
  (`/etc/apparmor.d/usr.libexec.nexoris.nexoris-helper`) confines the only privileged component to
  reading the NEXORIS catalog/data, writing the journal, and exec-ing its fixed tool set. It ships in
  **complain** mode and is syntax-validated only, because no kernel available to the project has a usable
  AppArmor LSM; moving it to enforce after exercising it on an AppArmor-capable install is tracked
  (KNOWN-ISSUES H1).
* `sysctl`: `kptr_restrict=2`, `dmesg_restrict=1`, `unprivileged_bpf_disabled=1`, `bpf_jit_harden=2`,
  `yama.ptrace_scope=1`, protected links/fifos/regular files, `kexec_load_disabled=1`.
* Rarely used network protocols blacklisted (DCCP, RDS, TIPC, X.25…). SCTP, CAN and all filesystems are
  deliberately left available because assessment and DFIR work needs them.
* auditd rules: identity databases, sudoers, `sudo`/`pkexec`, the helper, the catalog, persistence
  locations, kernel modules, time changes, nft.
* Integrity (M6): `debsums` for package file verification, and **AIDE** file-integrity monitoring over the
  NEXORIS binaries, Python package, catalog, lab definitions, polkit policy, sudoers, sshd and audit config
  (`/etc/aide/aide.conf.d/50-nexoris.conf`). The baseline is built on first boot by
  `nexoris-aide-init.service` (it cannot be built in the chroot); the Control Center's Security page and the
  helper's `integrity-check` action run `aide --check` against it.
* Hardening baseline (M6): a Lynis profile (`/etc/lynis/custom.prf`); target index ≥ 70 on a booted
  install (KNOWN-ISSUES H3).

### 11.5 Data protection
* Full-disk encryption: Calamares "Encrypt system" option (`cryptsetup-initramfs`), **LUKS1**
  (`luksGeneration: luks1`) for broad GRUB/firmware unlock compatibility. Verified end-to-end under QEMU by
  `scripts/validation/luks_install_test.py`: encrypted install, offline `crypto_LUKS`/LUKS1 header check,
  and a boot that reaches the greeter only after the initramfs passphrase (KNOWN-ISSUES H5).
* Secrets: KeePassXC; per-user database files are mode 0600.
* Session recording (`nxrecord`) writes a log plus its SHA-256 for evidence.

### 11.6 Supply chain
* APT: signed Debian repositories only; `--apt-secure true`; the build verifies Release signatures
  with `debian-archive-keyring`.
* No third-party APT repositories by default (Trivy, Metasploit and PowerShell repositories are opt-in).
* Upstream releases installed only after checksum and signature verification (Phase 5 automation).
* Container images from official publishers; release builds pin images by digest (Phase 7).
* NEXORIS packages: reproducible builds (tested). **NEXORIS APT repository** built and signed with a
  dedicated release key by `scripts/release/build_apt_repo.py` (standard Debian archive: signed
  `Release`/`InRelease`, `Packages{,.gz,.xz}`, `pool/`); verified end-to-end — `apt update`/download
  succeed via a `Signed-By` keyring and a tampered index is rejected — by `scripts/release/verify_apt_repo.py`
  (5/5). The image ships the archive keyring to `/usr/share/keyrings/nexoris-archive-keyring.gpg` and a
  deb822 source to `/etc/apt/sources.list.d/nexoris.sources`, shipped `Enabled: no` until the archive is
  publicly hosted. The private release key is held OFFLINE and never committed; the committed keyring is a
  development key, replaced by the production public key at release (M7).
* Release artifacts (ISOs, OVA, VM images): a single signed `SHA256SUMS` manifest with a detached + clearsigned
  signature, produced and checked by `scripts/release/sign_release.py` — confirming downloads are authentic,
  not merely intact (M7).

### 11.7 Responsible use controls
* Install-time authorisation acknowledgement for `intrusive`/`exploit` tools, recorded in the activity log.
* Projects record authorisation reference and authoriser; scope is mandatory input for workspace actions.
* `nexoris-scope check|filter` lets terminal workflows enforce the same scope (exit code 3 when out of scope).
* Wide ranges (wider than /16 IPv4, /48 IPv6) require explicit confirmation; multicast and reserved ranges are rejected.

---

## 12. Development roadmap

| Phase | Scope | Exit criteria |
|---|---|---|
| 1 Architecture | this document, catalog, verified package selection, repo | **done** |
| 2 Debian foundation | live-build tree, staged build, hooks, Calamares, boot on BIOS+UEFI | ISO boots to Plasma in QEMU BIOS and OVMF; Calamares installs to disk |
| 3 Visual identity | Plymouth theme, Calamares branding, SDDM theme, icon set, welcome app | no Debian branding visible in live session or installer |
| 4 Control Center | dashboard, tool manager, navigation (**M1 done**); Security settings page (**M6 done**); firewall exceptions via helper (Phase 9) | GUI tests + manual UX review |
| 5 Toolkit | signed release installer, version/update tracking, dependency view, licence/provenance view | every catalog tool installs/removes cleanly on a fresh VM |
| 6 Workspaces | scan profiles with scope enforcement, Nmap/Nuclei import, findings, evidence UI, PDF reports, ATT&CK planner, custody UI, OSINT collectors | end-to-end engagement on the lab produces a report |
| 7 Lab | Podman/Compose lab with Juice Shop, DVWA, WebGoat, AD lab guide; snapshots/reset; service stacks | lab fully isolated (tested with nftables counters) |
| 8 Hardening | helper AppArmor profile (**M6**, complain mode — enforce pending an AppArmor-capable kernel), AIDE (**M6 done**), Lynis profile + baseline (**M6**; ≥70 target not yet measured on a booted install), tested LUKS disk encryption (**M6 done**), Security settings page (**M6 done**); CIS mapping, signed custody chain head (Phase 9) | Lynis ≥ 70 on booted install; security test suite green |
| 9 Distribution | VMware/VirtualBox OVAs (export pipeline **done M2**), signed SHA256SUMS (**M7 done**), signed NEXORIS APT repo + shipped keyring/source (**M7 done, archive not yet hosted**), Professional ISO (**M7**), release docs (**M7**, `RELEASE.md`); real VMware/VirtualBox/hardware testing pending | release checklist passes on all formats |

---

## 13. Hardware requirements

| | Minimum | Recommended | Notes |
|---|---|---|---|
| CPU | 2 cores x86-64 (x86-64-v1) | 4–8 cores | Debian 13 amd64 baseline; virtualisation extensions for nested labs |
| RAM | 4 GB | 8–16 GB | Plasma idles around 1–1.5 GB; Greenbone ≈4 GB; Timesketch ≥8 GB; BloodHound CE ≈2 GB |
| Storage | 40 GB | 80 GB SSD | Core ISO is a few GB; SecLists >1 GB; container images and feeds grow fast |
| Firmware | UEFI or legacy BIOS | UEFI with Secure Boot | |
| GPU | any (software rendering works) | OpenCL/CUDA GPU | only for hashcat; not available inside VMware/VirtualBox |
| Wi-Fi | — | adapter with monitor mode | for Aircrack-ng; USB passthrough in VMs |

---

## 14. Main technical risks

| # | Risk | Impact | Mitigation |
|---|---|---|---|
| R1 | Upstream offensive tools not packaged in Debian (≈half the list) drift, break or get abandoned | tool installs fail | per-user installs, maintenance flags, catalog tests, Phase 5 version tracking; prefer maintained alternatives (NetExec over Kerbrute) |
| R2 | Go/Rust tools need newer toolchains than Debian ships (Go 1.24, Rust 1.85) | `go install`/`cargo install` failures | `GOTOOLCHAIN=auto` (fetches toolchains from proxy.golang.org); rustup documented; catalog notes |
| R3 | No VirtualBox Guest Additions in Debian | no clipboard in VirtualBox | VMSVGA for resize; optional Guest Additions step; DKMS + MOK under Secure Boot documented |
| R4 | Secure Boot breaks with out-of-tree modules (VirtualBox GA, some Wi-Fi/GPU drivers) | modules refuse to load | MOK enrolment guide; NEXORIS ships no out-of-tree modules |
| R5 | Changing `os-release` (`ID=nexoris`) confuses vendor installers that check `ID=debian` | third-party installers refuse | `ID_LIKE=debian`, `VERSION_CODENAME=trixie`, `DEBIAN_VERSION_CODENAME`; Debian's file kept as `os-release.debian` via dpkg-divert |
| R6 | Calamares Debian settings show Debian branding and defaults | identity inconsistency | NEXORIS Calamares branding package in Phase 3 |
| R7 | Firewall default-deny surprises users (reverse shells, listeners in labs) | "tool doesn't work" reports | `allowed_tcp_in` set + Control Center firewall exceptions (Phase 8); documented |
| R8 | Docker installed alongside nftables | Docker's iptables-nft rules and ours interact | our table never flushes others; Docker disabled by default; Podman default |
| R9 | Large ISO (Plasma + firmware + tools) | slow downloads, USB size | profiles; tools on demand; xz squashfs |
| R10 | Legal and reputational misuse of offensive tooling | harm, liability | nothing offensive preinstalled on Core; authorisation records, scope enforcement, audit logging |
| R11 | Build reproducibility (mirror drift, timestamps) | unverifiable images | `SOURCE_DATE_EPOCH`, reproducible NEXORIS debs, snapshot.debian.org pinning for release builds (Phase 9) |
| R12 | Proprietary tools (Burp, WPScan data) | licence violations | never redistributed; vendor download flow |

---

## 15. Milestone 1 — "Foundation & Control Center core"

**Goal:** a reproducible build pipeline that produces a bootable Core ISO containing a working,
tested NEXORIS Control Center with the security baseline applied.

| Deliverable | Status |
|---|---|
| Tool catalog (82 tools), JSON-Schema validation, verified against Debian 13 | done, tested |
| Control Center: dashboard (live data), tool manager (status detection, install/update/remove, favorites, search), workspaces (projects + enforced scope), learning center | done, unit + offscreen GUI tested |
| Privileged helper + polkit policy (allow-list, removal safety, audit) | done, security tested (dry-run) |
| SQLite schema incl. hash-chained chain of custody | done, tested |
| `nexoris-scope` CLI | done, tested |
| Packages: control-center, branding, hardening, terminal | done; reproducibility tested |
| live-build tree, profiles, hooks, staged build script, ISO validator (27 checks) | done; Core ISO built and validated — see `documentation/installation/BUILD-REPORT.md` |
| NEXORIS boot menus (GRUB + ISOLINUX), console banner, Plasma global theme | done; verified in boot screenshots |
| Boot tests in QEMU (TCG): UEFI + Secure Boot, BIOS, serial | executed; results in the build report |
| Disk installation, VMware/VirtualBox, Offensive/Professional images | not yet executed (Phase 9 / next milestones) |

See `KNOWN-ISSUES.md` for limitations.
