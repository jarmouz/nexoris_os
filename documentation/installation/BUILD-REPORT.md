# Build and test reports

Every result in these reports comes from a command that ran; nothing is extrapolated. Re-run the
commands in [BUILDING.md](BUILDING.md) to reproduce them. Host for all milestones: Ubuntu 24.04
container, 4 vCPU, 15 GiB RAM, **no KVM** (QEMU TCG emulation, 10–30× slower than KVM).

# Milestone 7 — distribution (signed repository, signed checksums, Professional ISO)

## What was built

- **Signed NEXORIS APT repository** (`scripts/release/build_apt_repo.py`): a standard Debian archive
  (`dists/stable/{Release,InRelease,Release.gpg}`, `main/binary-amd64/Packages{,.gz,.xz}`, `pool/`) built
  from the NEXORIS `.deb`s and signed with the release key. `--generate-key` creates a throwaway key for CI.
- **Repository verifier** (`scripts/release/verify_apt_repo.py`): serves the repo over localhost, points apt
  at it via a `Signed-By` keyring, and asserts the full client path.
- **Shipped archive trust** in the image: `/usr/share/keyrings/nexoris-archive-keyring.gpg` (public key) and
  `/etc/apt/sources.list.d/nexoris.sources` (deb822, `Signed-By` the keyring, **`Enabled: no`** until hosted).
- **Signed release manifest** (`scripts/release/sign_release.py`): one `SHA256SUMS` over the ISOs/VM images,
  detached + clearsigned; `--verify` checks the signature and every present checksum.
- **Professional ISO**: the full Debian-packaged toolset edition (tiers core+optional+advanced+hardware).
- Release documentation: [RELEASE.md](RELEASE.md).

## Signed APT repository (executed)

`verify_apt_repo.py` against a freshly built, `--generate-key`-signed repo:

| Check | Result |
|---|---|
| `apt-get update` with the `Signed-By` keyring (signature verified) | PASS |
| `nexoris-hardening` offered from the repo (`apt-cache policy`) | PASS |
| `apt-get download nexoris-control-center` (checksum-verified) | PASS |
| Tampered `Packages`/`Packages.gz`/`Packages.xz` **rejected** (hash ≠ signed Release) | PASS |
| `apt-get update` succeeds again after restoring the index | PASS |
| **Total** | **5 passed, 0 failed** |

Packaging tests confirm the image ships the keyring (binary, non-conffile) and the disabled deb822 source
with `Signed-By` pointing at the keyring (`tests/build/test_packages.py`, 25 passed).

## Signed release checksums (executed)

`sign_release.py` over the **real** Core and Offensive ISOs, then `--verify`:

| Check | Result |
|---|---|
| `SHA256SUMS` written; signature `SHA256SUMS.gpg` + `SHA256SUMS.asc` produced | PASS |
| Core ISO hash matches the previously recorded `.sha256` (`72e758ee…`) | PASS |
| `--verify`: signature good, both ISO checksums verify | PASS (2 verified) |
| Unit tests: good / tampered-artifact / tampered-manifest / wrong-key / partial-mirror | PASS (6 passed) |

An artifact tampered after signing fails its checksum while the manifest signature stays valid; a tampered
manifest or a wrong key fails signature verification (exit 1). Verified directly and in `tests/release/`.

## Professional ISO (executed)

Built with `build-iso.sh professional` (proxy CA trusted for the in-chroot apt, `SOURCE_DATE_EPOCH` pinned):

| Property | Value |
|---|---|
| Image | `nexoris-professional-1.0-amd64.hybrid.iso`, 3.65 GB |
| Catalog tools preinstalled (apt, core+optional+advanced+hardware) | 42 tools / 45 packages |
| Packages in the image | 2355 |
| `validate-iso.sh` build checks | **35 passed, 0 failed** |
| NEXORIS verify hook (branding/packages in chroot) | OK |
| Live boot, UEFI **Secure Boot enforced** (OVMF + Microsoft keys), to the NEXORIS desktop | **PASS** (VM alive 1681 s, desktop rendered) |

`boot_test.py uefi-sb` PASSed: the GRUB menu rendered, the default entry booted under enforced Secure Boot,
and the VM stayed alive through the full screenshot schedule (a crash powers off under `-no-reboot`). The
captured desktop (`screenshots/m7-professional-live-secureboot.png`) shows the NEXORIS Welcome app with
**Firewall: Active** (nftables default-deny), **AppArmor: Enabled**, and **Secure Boot: Enabled (enforcing
signed boot loaders and kernels)**, the branded "Install NEXORIS OS" launcher, and the NEXORIS Plasma theme.
The Welcome app's "Updates" row reads *Unknown — apt list failed* in this offline boot-test VM (no reachable
mirror; the NEXORIS source ships disabled), a live-session cosmetic only.

## Not tested in this milestone

- Real VMware Workstation / VirtualBox / hardware (QEMU + structural OVA checks only — B4).
- A hosted archive: the repository and signing were exercised locally; the source ships disabled (D1–D3).
- Full install of the Professional edition (the install path is proven on Core; Professional was live-booted).

# Milestone 6 — security hardening

Date: 2026-12-17 · Component: `nexoris-control-center` 0.1.0, `nexoris-hardening` 0.1.0 · Roadmap:
Phase 8. Covers the Control Center helper AppArmor profile, AIDE file-integrity monitoring, a Lynis
baseline, a Settings → Security page, and an end-to-end LUKS (full-disk-encryption) install test.

## What was built

| Area | Implementation |
|---|---|
| Helper AppArmor profile | `config/security/apparmor/usr.libexec.nexoris.nexoris-helper` attaches to the privileged helper, reads only the NEXORIS catalog/data, writes only `/dev/log`, and may exec only the fixed set of tools it drives (`apt-get`, `dpkg`, `aide`, `aideinit`, `nft`, `aa-status`, `auditctl`). Ships in **complain** mode (see KNOWN-ISSUES H1). Installed to `/etc/apparmor.d/` and loaded by `apparmor.service` on the installed system |
| File-integrity monitoring | `config/security/aide/50-nexoris.conf` adds AIDE rules (Debian `Full` group) over the NEXORIS binaries, Python package, catalog, lab definitions, polkit policy, sudoers, sshd and audit config. `nexoris-aide-init.service` builds the database on first boot (it cannot be built in the chroot). Helper gains `integrity-check` / `integrity-init` actions |
| Helper status actions | `integrity-check`, `integrity-init`, `audit-status` added to `nexoris-helper`; each re-validates argv, runs a fixed command, never a shell. polkit message broadened |
| Settings → Security page | `nexoris_cc/ui/settings.py`: cards for Firewall (live nftables ruleset via the helper), AppArmor, File integrity (AIDE, with a confirm-gated rebuild), Audit, and Automatic updates. Parsing is isolated in the pure, unit-tested `nexoris_cc/security.py` |
| Lynis baseline | `config/security/lynis/custom.prf` (`/etc/lynis/custom.prf`); low-risk suggestions adopted into `nexoris-hardening` Recommends |
| Packaging | The four security files are added to `nexoris-hardening`; the postinst enables `nexoris-aide-init.service` and reloads the AppArmor profile when a live AppArmor LSM is present |

## Tests (executed)

| Suite | Where | Result |
|---|---|---|
| Whole repository (`python3 -m pytest`) | build host: Ubuntu 24.04, Python 3.13 | **250 passed**, 1 deselected |
| New security unit + GUI tests (`test_security.py`, `test_settings_gui.py`, helper argv) | build host | 15 passed |
| Package build + contents (`tests/build/test_packages.py`) | build host | **23 passed** — asserts the AppArmor/AIDE/Lynis files and the postinst steps are in `nexoris-hardening`, and that the build stays reproducible |
| AppArmor profile syntax | Debian 13 | `apparmor_parser -Q` accepts the profile (cannot be loaded/enforced here — no AppArmor LSM, K9/H1) |
| AIDE rules | Debian 13 | database init → clean check → tamper detection verified; `aide --config-check` passes with the rules merged into Debian's `aide.conf` |
| `security.py` parsers | Debian 13, against **real** tool output | AIDE "changed" parsed; `aa-status` "apparmor not present" → graceful not-loaded; `auditctl -s` parsed |
| Lynis audit | Debian 13 container | floor index 54 → 58; details and honest caveat in [m6-lynis.txt](m6-lynis.txt) |
| **LUKS encrypted install** (`luks_install_test.py`) | QEMU TCG (no KVM) | **22/22 passed** across three phases — see below |

## LUKS full-disk-encryption test (executed)

`scripts/validation/luks_install_test.py` drives the real installer with "Encrypt system" ticked,
then proves the result is genuinely encrypted three independent ways. Full log:
[m6-luks.txt](m6-luks.txt).

| Phase | Result |
|---|---|
| install (~35 min) | **4/4** — Calamares ran every job; session log shows real `cryptsetup luksFormat`/`luksAddKey` on `/dev/vda2` (root) and `/dev/vda3` (swap). Partitions page: [screenshots/luks-encrypt-partitions.png](screenshots/luks-encrypt-partitions.png) (both volumes labelled LUKS, green "passphrases match") |
| inspect (offline, `qemu-io`) | **8/8** — the GPT is read and both the root and swap partitions carry a LUKS1 header (magic `LUKS\xba\xbe`, version 1, AES cipher), read straight from the qcow2 without the passphrase |
| boot (Secure Boot, fresh NVRAM) | **10/10** — the disk reaches login **only after the initramfs passphrase**; inside: dm-crypt open, root on `/dev/mapper/*`, `/etc/crypttab` present, `cryptsetup status` active, Secure Boot still enforced, zsh shell, no failed units. Booted greeter: [screenshots/luks-booted-greeter.png](screenshots/luks-booted-greeter.png) |

LUKS1 is used deliberately (`partition.conf: luksGeneration: luks1`) for broad GRUB/firmware unlock
compatibility; a keyfile unlocks the swap volume from the root passphrase, so only one passphrase is
typed at boot.

## Bugs found and fixed during Milestone 6

- **`security.py` audit card showed "enabled · enabled 1".** `parse_audit` now returns the detail
  (failure/backlog/lost) without repeating the enabled flag.
- **PDF/text parsers** — none new this milestone; the M4 kerning fix stands.
- **LUKS test harness:** the first Users-page navigation put the password into the username field
  (install stalled with Install disabled). Caught from the `07-users` screenshot before the long
  install committed; the field order now mirrors the proven `install_test` sequence (verified by the
  corrected screenshot before re-running).
- **`apt-listbugs` broke the ISO build and would phone home.** It had been adopted from a Lynis
  suggestion; it installs an APT hook that queries the Debian bug tracker over the network on every
  apt run, which failed `lb chroot` ("apt-listbugs apt returned an error code") and is inappropriate
  for a security distro. Removed from the hardening Recommends; the Core ISO then rebuilt cleanly.
- **The installer's EFI-fallback step failed on current Trixie Calamares.** The freshly-pulled
  Calamares mounts the target at `/tmp/user/0/calamares-root-XXXX`, not `/tmp/calamares-root-XXXX`;
  `nexoris-efi-fallback` was anchored to the old path and reported "installation target not mounted",
  failing the install at job 34/42. Fixed to match the mount wherever Calamares puts it; regression-tested.

## Core ISO rebuilt with M6 and verified on an installed system (executed)

The Core ISO was rebuilt with the M6 `nexoris-hardening` package (35/35 build checks; 2103 packages;
`nexoris-aide-init` enabled, `apt-listbugs` absent, the four security files present in the image) and
run through the standard install test (`install_test.py --phase all`) under QEMU TCG:

| Phase | Result |
|---|---|
| install + offline inspect | **46/46 passed** — Calamares ran all 42 jobs ("completion: succeeded"), including the fixed EFI-fallback step; the installed ESP, fstab, APT and Secure-Boot layout all verified |
| boot (Secure Boot) | **79/80 passed** — includes, on the booted installed system: **the `nexoris-helper` AppArmor profile is loaded**, `nexoris-aide-init.service` is enabled, the Lynis profile and the helper polkit policy are present, plus the full M1–M5 boot suite (AppArmor active, nftables/auditd/apparmor services, zsh, Secure Boot enforced, NEXORIS greeter + Plasma login, NEXORIS Welcome opens and KDE's does not) |

The single failure is a **test-timing** issue, not a product defect: `nexoris-aide-init` runs `aideinit`,
which scans the whole installed system to build the baseline, and under TCG that takes far longer than
the check's wait window — the service was still `activating` (building `aide.db.new`) when the check
ran. The AIDE **mechanism** is confirmed (service enabled and running on first boot) and the full AIDE
init → clean-check → tamper-detect cycle was verified separately in Debian 13 (see the Tests table).
See KNOWN-ISSUES B13.

# Milestone 5 — isolated lab

Date: 2026-12-17 · Component: `nexoris-control-center` 0.1.0 · ISO images: not rebuilt (ship the
engine and Lab page from the next build).

## What was built

| Area | Implementation |
|---|---|
| Engine (`nexoris_cc/lab.py`) | Deploy / start / stop / reset / snapshot / restore of lab apps on a rootless Podman (or Docker) network. Network `nexoris-lab` is created **`--internal`** (bridge `nxlab0`, no route out); every published port is bound to `127.0.0.1`; images are pinned by digest; built images are tagged `localhost/nexoris-lab/*`. Commands are argv lists only — the sole user input on a command line is a snapshot name, validated against a strict pattern |
| Isolation self-test | `verify_isolation()` checks the network is internal, the bridge is `nxlab0` and all published ports are loopback-only, then runs a throw-away probe container that confirms no host reachability, no IPv4/IPv6 egress, no outside DNS and no default route |
| Lab apps | OWASP Juice Shop, OWASP WebGoat (+ WebWolf), DVWA (+ MariaDB), and an Active Directory training domain: a Samba 4 DC (`NEXLAB.LOCAL`, weak accounts — Kerberoastable SPN, AS-REP-roastable user, helpdesk in Domain Admins) plus an attack box (nmap, Impacket, ldap/smb/kerberos tools, John) on the lab network |
| VM lab | `nexoris-lab-vm` (`scripts/lab/metasploitable.py`): download + SHA-256 verify + unpack Metasploitable 2, then boot under QEMU with `restrict=on` user networking and every service forwarded to `127.0.0.1` only |
| Control Center | Isolated Lab page: deploy/start/stop/reset, snapshot/restore, open-in-browser and isolation self-test, in a worker thread; per-app warning, access notes, URLs and exercises; "Create practice project" button makes a Pentest project scoped to 127.0.0.1 |
| CLI | `nexoris-lab` (list/status/up/start/stop/reset/rm/urls/shell/verify/snapshot/snapshots/restore/rmsnapshot) with a confirmation prompt for the vulnerable targets |
| Packaging | Lab definitions and container build contexts installed under `/usr/share/nexoris/lab`; `nexoris-lab` and `nexoris-lab-vm` wrappers; lab nav icon; `Suggests: qemu-system-x86, docker.io` |

## Tests (executed)

| Suite | Where | Result |
|---|---|---|
| Whole repository (`python3 -m pytest`) | build host: Ubuntu 24.04, Python 3.13 | **233 passed**, 1 deselected (no sshd) |
| Whole repository | Debian 13, PySide6 6.8.2 (the version NEXORIS ships) | **233 passed**, 1 deselected |
| Lab engine + CLI unit tests (fake runner) | build host | 21 passed (loopback binding, internal network, digest pinning, snapshot/definition validation) |
| Metasploitable launcher argv | build host | 4 passed (restrict=on, loopback hostfwd, KVM flag, pinned checksum) |
| **Lab end-to-end** (`e2e_lab.py`, WebGoat) | Debian 13, rootless Podman 5.4.2 | **14/14 passed** — deploy + health, 8-point isolation self-test, scope allow/deny, workspace nmap scan + import, reset + health. Output: [m5-e2e-lab.txt](m5-e2e-lab.txt) |
| AD training lab | Debian 13, rootless Podman | DC provisions `NEXLAB.LOCAL` and serves LDAP; attack box resolves `dc` and queries the directory on the internal network; egress blocked, no default route |
| Metasploitable 2 VM | QEMU TCG (no KVM) | Booted; FTP (vsFTPd 2.3.4), SSH (OpenSSH 4.7p1), MySQL (5.0.51a), Telnet, HTTP answered on `127.0.0.1` only; no non-loopback forwards. Output: [m5-metasploitable-test.txt](m5-metasploitable-test.txt) |

Rendered Lab page: [`../user-guide/screenshots/lab.png`](../user-guide/screenshots/lab.png).

## Bugs found and fixed during Milestone 5

- **Samba DC crashed while provisioning under rootless Podman** — the default ID range (3,000,000+) is outside the 65,536 IDs a rootless container maps, so setting the SYSVOL ACLs failed. Fixed by moving Samba's ID range into the mapped range and keeping the NT ACLs in a tdb (`xattr_tdb`), both inside the container image.
- **QEMU host-forward rules were malformed** — the host/guest separator is a hyphen, not a colon; the VM would not start until fixed (now covered by a unit test).
- **A deferred dashboard refresh could crash on shutdown** with "Cannot operate on a closed database"; the activity log now degrades gracefully when the database is closed.

# Milestone 4 — workspaces

Date: 2026-12-17 · Component: `nexoris-control-center` 0.1.0 · ISO images: not rebuilt (see W9 in
[KNOWN-ISSUES.md](../architecture/KNOWN-ISSUES.md))

## What was built

| Area | Implementation |
|---|---|
| Storage | Database migration 2; per-project private folders (`scans`, `evidence`, `analysis`, `exports`, `reports`, mode 0700) |
| Pentest | Six scan profiles (nmap ×4, nuclei, WhatWeb) launched as the user after a scope, authorisation, date-window and RoE check; Nmap XML (defusedxml), nuclei JSONL and WhatWeb JSON importers; assets and services; findings with CVSS 3.1 base scoring |
| Evidence | Read-only stored copy with verified hash (or in-place hashing for large images); hash-linked chain of custody; evidence linked to findings |
| Red Team | Rules of Engagement records; offline MITRE ATT&CK Enterprise 20.1 (generated from MITRE's STIX bundle, SHA-256 pinned, with MITRE's notice); campaigns with per-target techniques and outcomes; ATT&CK Navigator layer export; Atomic Red Team test selection and execution-plan export; MITRE Caldera REST client and operation import |
| DFIR | mmls, fsstat, fls + mactime, Volatility 3 (fixed plugin list) and ExifTool launchers on the verified copy; outputs kept as evidence with *analyzed* custody events; timeline from Sleuth Kit body files and imported mactime / Plaso / l2tcsv CSV |
| OSINT | DNS (dnspython), certificate transparency (crt.sh), subfinder; in-scope flag on every result; promotion to assets; JSON + CSV export as evidence |
| Reports | PDF per project kind (Qt `QPdfWriter`): authorisation, scope, RoE, activity, assets, findings, campaigns, OSINT, timeline, evidence register re-hashed at generation, chains of custody, activity log |
| UI | Tabbed workspaces (6 / 6 / 5 / 4 tabs); Learning Center with workflow guides, four exercises, offline ATT&CK browser, OWASP Top 10 (2021), references and tool documentation |

## Tests (executed)

| Suite | Where | Result |
|---|---|---|
| Whole repository (`python3 -m pytest`) | build host: Ubuntu 24.04, Python 3.13, PySide6 6.12 | **260 passed**, 1 skipped (no sshd) |
| Whole repository | Debian 13 chroot: Python 3.13, PySide6 6.8.2 (the version NEXORIS ships) | **256 passed**, 5 skipped (shellcheck, zsh, rsvg-convert, QtQuick, sshd not installed there) |
| New in this milestone | `test_scans` 22, `test_cvss` 15, `test_redteam` 8, `test_osint` 4, `test_dfir` 3, `test_reports` 3, `test_workspaces_gui` 6, `test_learning` 5 | 66 tests, included above |

Real tools used by these tests: **nmap** scans a throw-away HTTP service on 127.0.0.1 (from the engine
and from the GUI's Scans tab); **Sleuth Kit** analyses an MBR disk image with an ext4 partition and a
deleted file, built by the test; **pdftotext** reads every generated report. DNS collection queries a
local authoritative DNS server started by the test.

### End-to-end run on the installed package (executed)

`scripts/validation/e2e_workspaces.py` drove all four workspaces through the **installed**
`nexoris-control-center` package (`python3 -I`, so not the checkout) as an unprivileged user in the
Debian 13 system: **21 of 21 checks passed**. Output: [m4-e2e-workspaces.txt](m4-e2e-workspaces.txt).
It covers a real nmap scan and import, an out-of-scope refusal in each workspace, CVSS scoring,
evidence storage and verification, an Atomic Red Team plan from real Atomic Red Team test definitions,
three Sleuth Kit analyses with their custody events, the deleted file in the timeline, DNS collection
and export, and the text of three PDF reports. The workspace screenshots in the
[user guide](../user-guide/CONTROL-CENTER.md) were taken in the same run.

Also run by hand in the same Debian system with the installed package: the **WhatWeb** profile against
a local web service (finished, asset imported with its fingerprint) and the **ExifTool** analysis of a
JPEG with EXIF data (camera make, model and date extracted; *analyzed* custody event recorded; chain
intact). Learning Center exercise 3's shell commands were run verbatim as an unprivileged user: `mmls`
finds the partition at sector 2048 and `fls` lists `exfil.zip` as deleted.

**crt.sh (live)**: once the host was allowed, the CT collector ran against the real service for
`example.com`: 88 results (certificates and 7 host names, among them `www`, `dev`, `m`, `products` and
`support.example.com`), all flagged in scope.

**MITRE Caldera 5.4.0** (from its official repository, run locally): health check, operation list, a
wrong API key ("Caldera refused the API key") and an unknown operation were checked with the NEXORIS
client. No agent was run, so operation import is tested with data in Caldera's link format only (W2).

## Defects found by these tests and fixed

- **PDF text: "fi" extracted as a ligature character** on Debian, so searching the report for "file"
  failed. Text shaping is now off for report text.
- **Report tables squeezed**: Qt's print path added its own 2 cm margins on top of the page margins
  (138 mm instead of 170 mm usable), and unbreakable ISO timestamps and 64-digit hashes forced columns
  wide, so IP addresses and statuses wrapped mid-word. Margins fixed; timestamps printed as
  `YYYY-MM-DD HH:MM:SS`; digests in four groups of 16; column widths retuned.
- **Dashboard crash after its page was destroyed**: a deferred refresh timer fired on a deleted widget
  (seen as a test failure on PySide6 6.8 only). The timer is now bound to the page.
- **Tab label "Evidence _custody"**: `&` was read as a shortcut marker.
- **Missing package dependencies**: `python3-defusedxml`, `python3-dnspython`, `qt6-svg-plugins` (the
  navigation icons stayed blank without it) and `fonts-dejavu-core` added; the ATT&CK data is installed
  to `/usr/share/nexoris/data/attack/`.

## Not tested in this milestone

nuclei, subfinder and Volatility 3 against real data (W3),
running an Atomic plan (W4), and the workspaces inside a booted NEXORIS image (W9).

# Milestone 3 — branding finished, toolkit installers and update tracking

Date: 2026-12-17 · Profile: `core` · Version: `1.0`

## Image

| File | SHA-256 | Packages |
|---|---|---|
| `nexoris-core-1.0-amd64.hybrid.iso` (3.0 GiB) | `285666aba7a1dd1a8949d2dd190798c09538cae66a80435fc3ad59bdd6218c54` | 2075 |

`validate-iso.sh`: **35 passed, 0 failed**. Test suite: **193 passed, 1 skipped** (plus 1 network test, run separately: passed). This image also carries the
Milestone 2 fixes that were not in the Milestone 2 ISOs (APT update stamp, live session never locks).
The Offensive ISO and the OVA/VDI were not rebuilt in this milestone.

## What was built

* **Verified release installer** (`nexoris-release`, per user, no root): latest GitHub release over
  HTTPS from GitHub hosts only, size limits, verification before anything is installed — SHA-256 from
  the release's checksum file (Trivy, Grype) or a minisign signature checked against the public key
  pinned in the catalog (Sliver) — binaries extracted by name only, linked into `~/.local/bin`, a
  manifest of what was verified. It refuses foreign hosts, untrusted certificates, mismatches,
  unsigned files and files in `~/.local/bin` it does not manage.
* **Update tracking** in the Tool Manager: installed vs. latest version from each tool's source (APT
  cache, PyPI, Go module proxy, crates.io, GitHub releases, upstream git); "Updates available" view.
* **Tool details**: dependencies (Debian `Depends`, or the toolchain needed), licence linked to SPDX,
  provenance — where the tool comes from and what was verified.
* **Login screen**: original NEXORIS SDDM theme (Qt 6 QML) — no account list, session choice,
  power buttons, authorised-use notice; SDDM's on-screen keyboard turned off.
* **NEXORIS Welcome** replaces KDE's Welcome Center: responsible use, live checks (firewall,
  AppArmor, Secure Boot, updates), shortcuts. KDE's Welcome Center plugin is diverted away.
* **Icons**: original icons for the Control Center, Welcome and installer; navigation icons.
* **Catalog install test** (`scripts/validation/catalog_install_test.py`).

## Catalog install and removal test (executed)

Every catalog tool was installed and removed in a fresh Debian 13 chroot (debootstrap) with the
NEXORIS packages, using the Control Center's own commands: the NEXORIS helper for Debian packages
(called directly as root — pkexec, the one step not exercised, needs a desktop session), and the
per-user argv as an unprivileged user otherwise. After installing, the Control Center's detection
must report the tool; after removing, it must not. Full table:
[catalog-test/catalog-install-results.md](catalog-test/catalog-install-results.md).

| Result | Tools |
|---|---|
| **pass** (installed, detected, removed, gone) | **65**: all 42 Debian packages except openssl; 12 pipx; 6 go; 1 cargo; 5 git |
| kept (protected) | 1: openssl — the helper refuses to remove it because `ca-certificates` would go with it (by design) |
| manual by design | 13: vendor software (Burp Suite, SharpHound), multi-container services (Greenbone, BloodHound CE, Caldera, Timesketch, SpiderFoot), releases without a verifiable recipe (Autopsy, Velociraptor), and 4 container images (rootless Podman does not run in a chroot; a pull is tested in the VM below) |
| blocked by the test network | 3: Trivy, Grype, Sliver — this build machine's proxy refuses GitHub API and release downloads (HTTP 403). The installer logic is tested against a local HTTPS server instead (10 tests, including real minisign signatures) |

The first run found three defects, fixed and re-run (pass):

| Tool | Defect | Fix |
|---|---|---|
| theHarvester | upstream's development branch now requires Python ≥ 3.14 (Debian 13: 3.13) | pinned to the 4.11.1 release tag |
| feroxbuster | releases after 2.11.0 do not build with Debian 13's Rust 1.85 | catalog version pins for cargo; pinned to 2.11.0 |
| ProjectDiscovery httpx | still "installed" after removal: Debian's unrelated `/usr/bin/httpx` (python3-httpx) matched by name | Go tools are detected only if the binary's Go build information names the catalog package |

## Installation and installed-system test (executed, final image)

`scripts/validation/install_test.py` on the image above, under QEMU TCG (no KVM), UEFI with Secure
Boot enforced: install through the live desktop's NEXORIS launcher, inspect the disk offline, then
boot the installed disk with Microsoft keys and an empty boot-entry store, log in on the console for
system checks, and log in **through the NEXORIS login screen** for desktop checks.
Result: **75 passed, 0 failed** (installation 41 min; results in
[m3-install-test.json](m3-install-test.json)).

New in this milestone, all passed:

| Check | How |
|---|---|
| SDDM is configured for and runs the NEXORIS theme | `/etc/sddm.conf.d`, greeter process arguments |
| Graphical login through the NEXORIS greeter starts Plasma | user name and password typed into the theme; `plasmashell` running as the user |
| NEXORIS Welcome opens at first login, KDE's Welcome Center does not | process checks; dpkg diversion of `kded_plasma-welcome.so` listed |
| Control Center reports Secure Boot **Enabled**, as the user | `nexoris_cc.sysinfo` run unprivileged |

| Login screen (installed) | First login (installed) |
|---|---|
| ![](screenshots/m3-installed-login-screen.png) | ![](screenshots/m3-installed-welcome.png) |

The live session shows NEXORIS Welcome with the installer shortcut, and no KDE Welcome Center:

![](screenshots/m3-live-welcome.png)

### Checked by hand in an installed VM (previous build of this milestone)

On the first Milestone 3 image (identical apart from the Secure Boot fix below), driven step by step:

* Control Center navigation icons, dashboard values ("index refreshed 2 min ago" — the APT stamp
  hook carried over from Milestone 2 works).
* Tool Manager **Check for updates** on the 17 preinstalled tools: real queries, 0 updates
  available (fresh install).
* Container tool through the Control Center's own command: `podman pull
  docker.io/aquasec/kube-bench:latest` as the user, detected as installed, `kube-bench version` →
  v0.17.0, removed with the Control Center's remove command, detected as gone. (The test VM had to
  trust this build machine's TLS-intercepting proxy CA; a normal network needs nothing extra.)

| Dashboard with navigation icons | Update check |
|---|---|
| ![](screenshots/m3-installed-dashboard-nav-icons.png) | ![](screenshots/m3-installed-update-check.png) |

### Defects found by the VM tests and fixed

| Defect | Fix |
|---|---|
| Secure Boot always "Unknown" in Welcome and the dashboard: the code used a wrong EFI variable GUID | correct `EFI_GLOBAL_VARIABLE` GUID, pinned by a test; the final image reports **Enabled** |
| Firmware without Secure Boot support (the live test's plain OVMF) shows "Unknown" | reported as **Disabled** when the EFI variable store has no SecureBoot variable. Fixed in source after the final image was built (unit-tested; not yet in an image) |
| Install test: completion not detected with this Calamares version; greeter assumed on tty1 (it is on tty2) | test fixed |

### Not tested in this milestone

* The release installer against real GitHub (this machine's proxy refuses GitHub downloads; see C9).
* pkexec prompt for the catalog's Debian packages in the installed VM (tested in Milestone 2).
* The Offensive ISO, OVA and VDI were not rebuilt (B11); VMware/VirtualBox themselves (B4).

# Milestone 2 — installable and fully branded

Date: 2026-12-17 · Profiles: `core`, `offensive` · Version: `1.0`

## Images

| File | SHA-256 | Packages |
|---|---|---|
| `nexoris-core-1.0-amd64.hybrid.iso` (3.0 GiB) | `4b0461b486680f2421061e22a088094ba3ed87c897017876372f41db6e727256` | 2074 |
| `nexoris-offensive-1.0-amd64.hybrid.iso` (3.2 GiB) | `1b2b814290a40b275f6ced015eb9934f76c24c737640f441f8ea827d252a008c` | 2311 (41 catalog packages) |
| `nexoris-core-1.0.ova` (4.4 GiB) | `e1a664dc32b2bf1e1fe3368ff4f0fd3021b6656b77ae29250742d2e61f7bd43e` | from the installed Core disk |
| `nexoris-core-1.0.vdi` (11.4 GiB) + `nexoris-core-1.0-virtualbox.sh` | `6a08a149…bb65` / `2f1cd64d…e8a3` | same guest data as the OVA disk |

Both ISOs: `validate-iso.sh` **35 passed, 0 failed** (adds to Milestone 1: offline package pool for the
installer, NEXORIS installer config and launcher, Debian launcher hidden, "NEXORIS OS Live" boot
entries, NEXORIS Plymouth theme in the live initrd). Test suite: **162 passed, 1 skipped**.

Not in these images yet (fixed in the source after they were built; next build): the apt hook that
records index refreshes for the dashboard (see defects below).

## What was built

* **NEXORIS installer** (`nexoris-installer` package): Calamares with its own configuration directory
  and branding (`/usr/share/nexoris/installer`), launched by "Install NEXORIS OS" on the live desktop;
  Debian's launcher is diverted away. Only removed from installed systems.
* **Boot branding**: NEXORIS Plymouth theme (procedurally drawn spinner, logo, password prompt) in the
  live and installed initramfs; boot menu entries "NEXORIS OS Live"; installed GRUB "NEXORIS OS".
* **Test tooling**: `vmctl.py` (QEMU driver: keyboard, mouse, screenshots, serial shell),
  `install_test.py` (drives a real installation), `inspect_installed_disk.py` (offline disk audit),
  `vm_image_test.py` (OVA package and boot test).
* **VM images**: `export_vm.py` generalizes a copy of an installed disk and writes OVA/VDI.

## Installation test (executed)

`install_test.py` on the Core ISO: live session over UEFI, the installer opened by double-clicking the
desktop icon, every page driven by keyboard. The test typed `operator` (a Debian system group) as the
user name: refused on the Users page; then `analyst` with a policy-compliant password. All 42 installer
jobs finished (about 35 min under TCG).

| Page | |
|---|---|
| ![](screenshots/live-desktop-installer.png) | ![](screenshots/installer-welcome.png) |
| ![](screenshots/installer-partitions.png) | ![](screenshots/installer-users-refused.png) |

Offline inspection of the installed disk (`inspect_installed_disk.py`): **46 passed, 0 failed**: GPT
with ESP, root partition named `nexoris`, swap partition in fstab; `os-release` NEXORIS; one regular
user, zsh, in `sudo`, hashed password; root locked; live user, live-boot, live-config, Calamares and
the installer removed; no SSH server; NEXORIS packages, shim and signed GRUB installed; GRUB entries
"NEXORIS OS" with AppArmor on the kernel command line; nftables, AppArmor, auditd enabled; SDDM, no
autologin; Plymouth theme in the initramfs; security repository configured, installation medium
removed from APT sources; ESP holds shim + GRUB in `EFI/debian` and **shim as `EFI/BOOT/BOOTX64.EFI`**.

## Installed system and VM image, booted with Secure Boot (executed)

Both boots used OVMF with Secure Boot enforced and a **fresh variable store without boot entries**, so
the firmware had to take the removable-media path (as a freshly imported VM or a moved disk does).

| Check | Installed disk (virtio) | OVA disk (SATA + e1000) |
|---|---|---|
| boots through shim fallback, `mokutil`: SecureBoot enabled | PASS | PASS |
| AppArmor LSM active, profiles loaded | PASS | PASS |
| `inet nexoris` nftables table; auditd, nftables, apparmor active | PASS | PASS |
| user shell zsh, in `sudo`; root locked; `os-release` nexoris 1.0 | PASS | PASS |
| swap partition active | test bug (`swapon` not on the user's PATH; check fixed) | PASS |
| SDDM running, no failed units, nothing listening on the network | PASS | PASS |
| Plymouth theme nexoris; GRUB upgrades keep the fallback (`force_efi_extra_removable`) | PASS | PASS |
| generalized: hostname `nexoris-vm`, new machine ID, only the `nexoris` account | — | PASS |

| | |
|---|---|
| ![](screenshots/installed-splash.png) | ![](screenshots/installed-login.png) |

The final OVA (`vm_image_test.py --package-only`): **10 passed**: OVF member order, SHA-256 manifest,
streamOptimized VMDK, capacity, AHCI controller, e1000 on NAT, EFI firmware, VMDK and VDI consistent
and identical. The boot column above ran on the first export; that export's OVF had a defect (below)
which the re-export fixed. The re-exported OVA disk was booted again for the tool test below (Secure
Boot, SATA, e1000: hostname, new machine ID and Secure Boot confirmed).

## Tool installation through the Control Center (executed, OVA VM)

Logged in on SDDM as `nexoris`, opened **NEXORIS Control Center** from the application launcher, Tool
Manager → `sqlmap` → Install. The Control Center showed the authorised-use warning, then KDE's polkit
dialog; after the password, `nexoris-helper` ran `apt-get install sqlmap`: **exit code 0**, status
"Installed 1.9.6-1". Verified from a shell: `dpkg-query` shows sqlmap 1.9.6-1; the journal holds the
helper's audit entries (`uid=1000 START/END action=apt-install packages=['sqlmap'] exit=0`); the helper
refuses `openssh-server` (not in the catalog) and `sqlmap;id` (invalid name) with exit code 77.
For this test only, the VM's APT used the build host's HTTPS proxy (`10.0.2.2`).

| | |
|---|---|
| ![](screenshots/vm-tool-install-warning.png) | ![](screenshots/vm-tool-install-polkit.png) |
| ![](screenshots/vm-tool-installed.png) | ![](screenshots/vm-control-center-dashboard.png) |

## Offensive ISO (executed)

Live session (UEFI, serial console): all toolkit packages present, e.g. nmap 7.95, sqlmap 1.9.6,
Wireshark/tshark 4.4.19, John 1.9.0, Hydra 9.5, masscan 1.3.2, gobuster 3.6.0, ffuf 2.1.0, Impacket
0.12.0, recon-ng 5.1.2, YARA 4.5.2, Sleuth Kit 4.12.1, Plaso 20241006, testssl.sh 3.2.1, Podman 5.4.2,
Docker 26.1.5. Docker is installed but not running; nothing listens on the network. The Control Center's
detection code reports **39 of 82** catalog tools installed (Core: 17).

Boot tests of the Offensive ISO (`boot_test.py`, QEMU TCG, 22-minute runs):

| Firmware | Result | Observed |
|---|---|---|
| UEFI, Secure Boot enforced | **PASS** | NEXORIS GRUB menu ("NEXORIS OS Live (amd64)"), Plymouth NEXORIS splash, live desktop with the *Install NEXORIS OS* icon at +240 s |
| Legacy BIOS | **PASS** | NEXORIS ISOLINUX menu, live desktop at +240 s |

In both runs the screen went black from +600 s onward. Investigation (live VM, serial console):
`kscreenlocker_greet` started 5 minutes into the session although the live session's
`kscreenlockerrc` said `Autolock=false` — the autostart entry wrote the setting after the screen
locker had read its configuration. The settings are now written at boot by a live-config component
(`/usr/lib/live/config/2100-nexoris-session`), before the session starts. Verified in the same VM by
running the component and restarting the session: after 12 minutes no screen locker, display on.
The ISOs in this report still contain the old autostart approach (B10).

| | |
|---|---|
| ![](screenshots/offensive-boot-menu-bios.png) | ![](screenshots/offensive-live-desktop-bios.png) |
| ![](screenshots/live-session-unlocked-12min.png) | *live session 12 min after login with the boot-time settings* |

## Defects found by these tests and fixed

| Found by | Defect | Fix |
|---|---|---|
| install run 1 | user name `operator` accepted on the Users page; `useradd` then failed at job 22 of 40 (group exists) and the install aborted | Debian system user/group names forbidden (test compares with `base-passwd`) |
| install run 1 | installed user got `/bin/bash`: Calamares 3.3 ignores the 3.2 key `userShell` | `user.shell: /bin/zsh`; inspection checks it |
| install run 1 | no swap partition on a 40 GB disk: Calamares only adds swap when disk > requiredStorage + 2.1 GiB + swap | installer minimum 25 GiB (40 GB stays the documented minimum); test |
| install run 1 | root partition labelled `debian` | `partitionLayout` with name `nexoris` |
| install run 1 | welcome banner unreadable (light text; Calamares runs as root with a light palette) | dark banner card; test checks the pixel background |
| install run 1 | live session locked the screen and blanked the display during the 35-min install (live password not shown to users) | first attempt (autostart) was too late — see Offensive ISO; live-config component writes the settings at boot; verified for 12 min in a live VM; test |
| disk inspection | `EFI/BOOT/BOOTX64.EFI` was a copy of the Debian-signed GRUB: with Secure Boot and no NVRAM entry (imported VM, moved disk) it would not boot | `nexoris-efi-fallback` installer job: `grub-install --force-extra-removable` (shim there) + debconf answer for upgrades; verified by booting with empty NVRAM |
| disk inspection | inspector crashed on the ESP (no vfat in the container) and followed SDDM's absolute symlink onto the host | ESP read with mtools; symlink resolved inside the image |
| VM export | `chpasswd` rejected the documented VM password through the image's pwquality policy | password set pre-hashed |
| OVA test | OVF `Item` elements had no namespace: importers would ignore CPU, memory, controller and NIC | `ovf:Item`; unit tests |
| Control Center in VM | dashboard "index refreshed 5 h ago" right after `apt update`: index files carry the archive's Last-Modified time | APT hook stamps successful updates; dashboard reads the stamp; test |
| test harness | VM disk with `cache=unsafe` lost the guarantee of durable writes when the host restarted mid-test | `cache=writeback` (honours guest flushes) |

## Not tested in this milestone

- VMware Workstation and VirtualBox themselves (not available here): the OVA/VDI were checked
  structurally and booted in QEMU on the hardware they declare (SATA/AHCI, e1000, EFI) — B4.
- Legacy BIOS installation, full-disk encryption (LUKS), btrfs/xfs, manual partitioning.
- A full ISO rebuilt with the live-config screen-lock fix (verified by applying it in a running live VM, not by a fresh build).
- Persistence on USB, real hardware, GPU, Wi-Fi firmware; the Professional profile; KVM timings.

---

# Milestone 1 — Core ISO

This section covers what was executed for the Milestone 1 Core image.

Date: 2026-12-16 · Profile: `core` · Version: `1.0`

### Build environment

| Item | Value |
|---|---|
| Host | Ubuntu 24.04 container, 4 vCPU, 15 GiB RAM, **no KVM** |
| Network | HTTPS-only egress through a TLS-intercepting proxy; `deb.debian.org` and `security.debian.org` allowed |
| live-build | 1:20250505+deb13u1 (Debian trixie package, installed with `dpkg -i`) |
| debootstrap | 1.0.141 (trixie) + `debian-archive-keyring` (trixie) |
| squashfs-tools / xorriso | 4.6.1 / 1.5.6 |
| QEMU / OVMF | 8.2.2 / edk2 2024.02 (TCG emulation only) |
| Python / PySide6 (tests) | 3.13 / 6.12.1 |

The build used `NEXORIS_BUILD_CA` (the proxy CA, build-time only); the validator confirms neither the CA
nor any proxy setting reaches the image.

### Image

| Item | Value |
|---|---|
| File | `nexoris-core-1.0-amd64.hybrid.iso` (3.0 GiB; squashfs 2.9 GiB) |
| SHA-256 | `94d020920477562ee272d1b656d7c23d595bf7d92100e380e53f3575d7f210f3` |
| Packages | 2073 (manifest: `nexoris-core-1.0.packages`) |
| Base | Debian 13.8 trixie: kernel 6.12.122, systemd 257.13, Plasma 6.3.6, SDDM 0.21, Calamares 3.3.14 |
| Boot chain | ISOLINUX (BIOS), shim 16.1 → GRUB 2.12 signed (UEFI, Secure Boot) |
| Security baseline | nftables 1.1.3, AppArmor 4.1.0, auditd; no SSH server |

The `.iso` itself is not committed (generated output, `build/dist/`).

### Static checks (executed)

| Check | Command | Result |
|---|---|---|
| Unit, GUI (offscreen), packaging, build-tree and security-config tests | `pytest` | **145 passed, 1 skipped** (sshd config test: no `sshd` binary in the build container) |
| Package lists and catalog vs. the real Debian 13 indexes | `scripts/validation/verify_debian_packages.py` | 115 list entries, 45 catalog packages, **0 problems** |
| Firewall ruleset syntax | `nft -c -f config/security/nftables/nexoris.nft` | OK |
| Shell scripts | `shellcheck` (in the test suite) | clean |
| `.deb` reproducibility | built twice, compared SHA-256 (in the test suite) | identical |
| In-chroot verify hook | `0900-nexoris-verify.hook.chroot` during `lb chroot` | OK |
| ISO validator | `scripts/validation/validate-iso.sh` | **27 passed, 0 failed** |

The validator checks El Torito BIOS + UEFI entries, hybrid MBR, signed shim, squashfs and kernel, the
NEXORIS packages, helper ownership/mode, polkit policy, catalog, firewall ruleset, Calamares, absence of
the build CA / proxy / SSH server, `os-release` identity in both `/usr/lib` and `/etc`, the Plasma
global theme, NEXORIS boot-menu theme and console banner, and dpkg health.

### Boot tests (executed, QEMU TCG)

`scripts/validation/boot_test.py`, 4 GiB RAM, 4 vCPU, software emulation (roughly 10–30× slower than KVM).

| Mode | Firmware | Result | Evidence |
|---|---|---|---|
| `uefi-sb` | OVMF with Microsoft keys enrolled, **Secure Boot enforced** | **PASS** — NEXORIS GRUB menu rendered (shim → signed GRUB verified), signed kernel booted, Plasma 6 live desktop with NEXORIS wallpaper/colours at +420 s | [boot menu](screenshots/boot-menu-uefi-secureboot.png), [desktop](screenshots/live-desktop-uefi-secureboot.png) |
| `bios` | SeaBIOS | **PASS** — NEXORIS ISOLINUX menu rendered, default entry booted, same branded Plasma live desktop at +420 s | [boot menu](screenshots/boot-menu-bios.png) |
| `serial` | direct kernel boot, console on ttyS0 | **PASS** — `graphical.target` reached (191 s wall-clock; kernel timestamp 123 s) | `build/dist/boot-tests/serial/serial.log` |

Excerpts from the serial run (journald forwarded to ttyS0; kernel timestamps):

```text
[   42.939557] systemd[1]: Finished nftables.service - nftables.
[   44.772683] systemd[1]: Finished audit-rules.service - Load Audit Rules.
[   46.395820] systemd[1]: Started auditd.service - Security Audit Logging Service.
[   39.471374] systemd[1]: apparmor.service - Load AppArmor profiles skipped, unmet condition check ConditionPathExists=!/run/live/overlay/work
[  121.426468] systemd[1]: Started sddm.service - Simple Desktop Display Manager.
[  123.345562] systemd[1]: Reached target graphical.target - Graphical Interface.
[  181.683621] systemd[1400]: Failed to start plasma-ksplash.service - Splash screen shown during boot.
```

The only failed unit was `plasma-ksplash.service` (start timeout under emulation, B7). The AppArmor
line is Debian's deliberate behaviour on the live overlay: **the live session runs without AppArmor
profiles** (K9). The firewall and audit services start.

![NEXORIS ISOLINUX menu (BIOS)](screenshots/boot-menu-bios.png)

![NEXORIS GRUB menu under Secure Boot](screenshots/boot-menu-uefi-secureboot.png)

![NEXORIS live desktop under Secure Boot](screenshots/live-desktop-uefi-secureboot.png)

### Defects found by these tests and fixed

| Found by | Defect | Fix |
|---|---|---|
| first `lb build` | `debian-archive-keyring` missing on the build host; live-build refused to bootstrap | documented build dependency; `install-build-deps.sh` |
| first `lb build` | build script kept going after a failed stage (`… | grep || true`) | stages run fail-fast, each with its own log |
| second `lb build` | the `contrib` area pulled `firmware-b43*-installer`, which downloads firmware from a third-party host during install → `lb chroot` exit 123 | `contrib` removed; test forbids it (B5) |
| package verification | Plaso commands live in `python3-plaso`, not `plaso` | catalog dependency added |
| GUI test | Tool Manager status never arrived (task object collected before its signal) | tasks kept alive until finished |
| zsh test | `no matches found: /sys/class/net/wg*` on hosts without VPN interfaces | null-glob qualifier |
| image inspection | wallpaper PNGs contained uninitialised memory in transparent areas | transparent fill before rendering; test |
| UEFI boot screenshot | boot menu showed live-build's stock Debian artwork | NEXORIS splash + GRUB/ISOLINUX theme; validator checks |
| serial console | console banner said "Debian GNU/Linux 13" | `/etc/issue` hook; validator check |
| serial boot test | harness could never see `graphical.target` (systemd stops console status once a getty owns ttyS0; ANSI colour codes) | journald forwarded to the console; ANSI stripped |
| live desktop screenshot | `/etc/os-release` was still Debian's (live-build copies it at bootstrap, before NEXORIS diverts `/usr/lib/os-release`), so Plasma said "Welcome to Debian GNU/Linux" | identity hook rebuilds `/etc/os-release`; verify hook + validator checks |
| live desktop screenshot | desktop used KDE's default wallpaper | NEXORIS Plasma global theme (`org.nexoris.desktop`) with layout and wallpaper default; tests |
| test suite | a packaging test created a `QGuiApplication` in-process, breaking later GUI tests | rasteriser test runs in a subprocess |

### Not tested in this milestone

- Installation to disk with Calamares (needs an interactive or scripted installer run; Phase 9).
- VMware Workstation and VirtualBox (not available here; the OVA/Packer pipeline is designed, not built — B2, B4).
- Persistence on USB, real hardware, GPU, Wi-Fi firmware.
- The Offensive and Professional profiles (package lists verified against Debian 13; images not built).
- Tool installation from the Control Center inside the booted image (covered by unit tests and helper dry-runs only).
- Behaviour under KVM (timings above are TCG).

Known limitations found by these runs: the desktop installer launcher still reads
"Install Debian" (Calamares branding, K4), the boot splash is Plymouth's stock spinner (K5), and boot
menu entries use live-build's generic labels (K7). AppArmor is not active in the live session (K9). See [KNOWN-ISSUES.md](../architecture/KNOWN-ISSUES.md).
