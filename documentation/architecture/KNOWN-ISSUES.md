# Known issues and limitations

Kept current with every milestone. "Planned" items have an owner phase in the roadmap.

## Platform

| # | Issue | Impact | Status |
|---|---|---|---|
| K1 | Debian 13 has no VirtualBox Guest Additions | no shared clipboard or drag-and-drop in VirtualBox; resize works with VMSVGA | documented workaround; optional GA install (Phase 9) |
| K2 | Out-of-tree kernel modules (VirtualBox GA, some Wi-Fi/GPU drivers) need MOK signing under Secure Boot | modules do not load until enrolled | documented |
| K3 | hashcat has no GPU inside VMware/VirtualBox | CPU-only cracking in VMs | inherent |
| K4 | ~~Calamares uses `calamares-settings-debian`~~ | — | **resolved in Milestone 2**: `nexoris-installer` (own configuration and branding) |
| K5 | ~~Plymouth uses a stock Debian theme~~ | — | **resolved in Milestone 2**: NEXORIS Plymouth theme |
| K7 | ~~Boot menu entries keep live-build's generic labels~~ | — | **resolved in Milestone 2**: "NEXORIS OS Live" entries (binary hook, validator check) |
| K8 | No installer entry in the boot menu: installation is started from the live desktop (Calamares) | users must boot the live system to install | by design (debian-installer is disabled); documented in INSTALLATION.md |
| K9 | **AppArmor profiles are not loaded in the live session.** Debian's `apparmor.service` skips itself on the live overlay (`ConditionPathExists=!/run/live/overlay/work`); nftables and auditd do start | live session runs without AppArmor confinement; installed systems load profiles (verified by booting an installed system, Milestone 2) | open — Phase 8: evaluate loading profiles on overlayfs; never weaken this silently |
| K10 | ~~First login opens KDE's Welcome Center~~ | — | **resolved in Milestone 3**: NEXORIS Welcome; KDE's Welcome Center plugin diverted; verified on an installed system: NEXORIS Welcome opens at first login, KDE's does not |
| K11 | ~~SDDM uses the Breeze layout~~ | — | **resolved in Milestone 3**: NEXORIS SDDM theme; on-screen keyboard turned off; verified on an installed system (login through the theme) |
| K12 | Installed APT sources (written by Debian's Calamares helper) enable `deb-src` lines and `trixie-backports` | larger index downloads; backports are not pinned higher, so nothing is pulled in by default | evaluate a NEXORIS `sources-final` step |
| K13 | VM images use the published account `nexoris`/`nexoris`; SDDM cannot handle an expired password, so a password change is not forced | anyone who knows the default can log in until it is changed | documented in the OVA annotation, the VirtualBox script and INSTALLATION.md; first-run prompt planned (Phase 9) |
| K14 | Installer floor is 25 GiB, below the documented 40 GB minimum (needed so Calamares adds swap on 40 GB disks) | small disks install but leave little room for tools and evidence | by design; documented |
| K6 | `ID=nexoris` in os-release may make vendor installers that check `ID=debian` refuse to run | rare third-party install failures | mitigated by `ID_LIKE=debian` and `DEBIAN_VERSION_CODENAME=trixie` |

## Control Center (Milestone 1)

| # | Issue | Status |
|---|---|---|
| C1 | ~~Firewall card shows service state only; reading the ruleset needs the helper and is not wired to the UI~~ | **resolved in Milestone 6**: the Settings → Security page reads the live ruleset through `nexoris-helper firewall-status` (parsed by `security.py`, GUI-tested) |
| C2 | "Updates" counts upgrades known to the *cached* APT index; it does not refresh the index (that needs root) | by design; refresh button via helper in Phase 4 |
| C3 | ~~`release` tools are manual~~ Trivy, Grype and Sliver install through the verified release installer (Milestone 3). Autopsy and Velociraptor still show instructions (no verifiable recipe: Velociraptor's signing key is not published where the project can pin it; Autopsy needs a Java/Sleuth Kit setup). Trivy and Grype are verified by checksum file only: their cosign signatures are not checked (cosign is not in Debian 13) | partly resolved |
| C4 | ~~Multi-container services cannot be deployed from the UI~~ | **partly resolved in Milestone 5**: the Isolated Lab page deploys the bundled labs (Juice Shop, WebGoat, DVWA+MariaDB, the Samba AD domain + attack box). Greenbone, BloodHound CE, Caldera and Timesketch are not yet packaged as lab apps |
| C5 | ~~Workspaces implement projects and scope only~~ | **resolved in Milestone 4**: scans, assets, findings, evidence and custody, campaigns, DFIR analysis and timeline, OSINT collection, PDF reports |
| C6 | Install/remove of pipx/go/cargo/git tools runs as the user without a sandbox beyond the per-user venv/dir | Phase 8/9: bubblewrap confinement (the per-user methods are unprivileged; AppArmor now confines the privileged helper) |
| C7 | ~~No AppArmor profile for `nexoris-helper`~~ | **partly resolved in Milestone 6**: a profile ships at `/etc/apparmor.d/usr.libexec.nexoris.nexoris-helper`, loaded by `apparmor.service` on the installed system. It ships in **complain** mode (see H1) until it can be exercised in enforce on an AppArmor-capable kernel; the Control Center GUI itself is still unconfined |
| C8 | Activity log is per user, not tamper-evident (the custody chain is); file-integrity monitoring now covers the NEXORIS binaries and configs via AIDE | Phase 9 |
| C9 | The release installer (Trivy, Grype, Sliver) has not run against real GitHub: this build machine's proxy refuses GitHub API and release downloads. It is tested against a local HTTPS server with real checksum files and minisign signatures | test on an unrestricted network before release |
| C10 | On UEFI firmware without Secure Boot support the Milestone 3 Core ISO reports Secure Boot "Unknown" instead of "Disabled" | fixed in source (unit-tested); included from the next build |

## Workspaces (Milestone 4)

| # | Issue | Status |
|---|---|---|
| W1 | ~~Certificate-transparency collection not tested against crt.sh~~ | **resolved**: run against the live crt.sh for `example.com` (88 results: certificates and 7 host names, all in scope; the wildcard name is not promoted to an asset) |
| W2 | The Caldera integration was checked against a real Caldera 5.4.0 server for the read-only calls only (health, operation list, wrong-key refusal, unknown operation). Importing an operation's links is tested with data in Caldera's link format; no Caldera agent was run, so no real operation has been imported | test in the isolated lab (Phase 7) |
| W3 | Not run against the real tools here: nuclei, subfinder (GitHub downloads are refused by this build machine's proxy) and Volatility 3 (not packaged in Debian 13; no memory image available). Their command lines are unit-tested and their output parsers use the formats from the tools' documentation and source | test with the tools installed |
| W4 | Atomic Red Team execution plans are generated and checked, never executed, by design: the operator runs them on authorised hosts. The plan has not been run through PowerShell's Invoke-AtomicRedTeam here | test in the lab (Phase 7) |
| W5 | Scans run as the user: nmap uses TCP connect scans; SYN, UDP and OS detection (which need root) are not offered | by design; a helper action for privileged scan profiles may be added in Phase 8 |
| W6 | The Caldera API key is stored in `~/.config/nexoris/caldera.json` (mode 0600), not in the desktop keyring | Phase 8: KWallet / Secret Service |
| W7 | PDF reports include the first 300 timeline events; the full timeline stays in the case database | by design; CSV timeline export planned |
| W8 | Report text is rendered without kerning (needed so "fi" and similar pairs copy out of the PDF as separate letters with PySide6 6.8) | cosmetic |
| W9 | The ISO images were not rebuilt in Milestone 4. The new Control Center package was built, installed in a Debian 13 system and tested there (unit and GUI suites, end-to-end script as an unprivileged user), but not inside a booted NEXORIS image | included in the next ISO build |

## Isolated lab (Milestone 5)

| # | Issue | Status |
|---|---|---|
| L1 | The isolation self-test's **egress and DNS** checks could only be shown to *fail closed* on the build machine, because that machine has no direct internet (all traffic goes through a proxy). The strongly verified checks are: the network is internal, the bridge is `nxlab0`, published ports are loopback-only, the lab cannot reach the host's LAN address (demonstrated with a control experiment on a normal network), and there is no default route | run the egress/DNS checks on a host with direct internet before release |
| L2 | Lab images and the Metasploitable archive are **pulled/downloaded at first use** from Docker Hub, GHCR and SourceForge; they are pinned by digest / SHA-256 but are not mirrored by NEXORIS | a signed NEXORIS mirror is a Phase 9 (repository) task; Docker Hub's unauthenticated pull rate limit can delay first deployment |
| L3 | Snapshots are **disabled for Juice Shop** because it rebuilds its database at every start; use its score-board "continue code" to carry progress across a reset | by design (documented in the app's note) |
| L4 | The AD lab and the Metasploitable VM were verified under **rootless Podman** and **QEMU TCG** respectively on the build host, not inside a booted NEXORIS image, and not under KVM | ISO rebuild + a KVM host before release |
| L5 | Running the labs needs an engine (Podman, installed by default via `50-containers.list.chroot`) and, for the VM lab, `qemu-system-x86` and ~3 GB of disk for Metasploitable | documented; the Lab page disables its controls and points to the Tool Manager when no engine is present |
| L6 | The AD lab's weak accounts and the Metasploitable services are **deliberately vulnerable**; the lab confines them to the internal network and loopback, but the user must not bridge them onto a real network | enforced by construction (no bridged/host-only option); warned in the UI and `LAB-NETWORKING.md` |

Test-machine-only settings used to exercise rootless Podman on the CI host (not part of NEXORIS, which uses cgroup v2): `/dev/net/tun` set to its Debian-default `0666`, and the test user's `containers.conf` set to `cgroupfs` + `runc` because the host runs hybrid cgroups.

## Hardening (Milestone 6)

| # | Issue | Status |
|---|---|---|
| H1 | **The `nexoris-helper` AppArmor profile ships in complain mode and has not been exercised in enforce.** It is syntax-validated with `apparmor_parser -Q` and **confirmed loaded by `apparmor.service` on a booted installed system** (the install test's boot phase sees `nexoris-helper` in `aa-status`), but its rules have never been tested denying/allowing real helper actions (no kernel available to the project enforces AppArmor — the build container has no LSM, K9). The profile also attaches to `/usr/libexec/nexoris/nexoris-helper`, a Python script — on an enforcing kernel the confinement may apply to the `python3` interpreter path instead and need an `ix`/named-profile adjustment | open: move to enforce after exercising it on an AppArmor-enabled installed system (KVM or hardware), then tighten; never claim enforce without that test |
| H2 | **AIDE's integrity database is built on first boot, not at build time** (`nexoris-aide-init.service`, a one-shot gated by `ConditionPathExists=!/var/lib/aide/aide.db`). The database therefore reflects the system *after* first boot, not a known-clean factory image; a compromise before first boot would be baselined as clean | by design (the DB cannot be built in the chroot/live overlay); documented. A signed, build-time baseline is a Phase 9 (repository) task |
| H3 | **The Lynis hardening index was measured in a container (floor 54→58), not on a booted install.** Controls that need a running system (sysctls in force, AppArmor enforce, auditd/nftables active) cannot be detected there and count against the score. The ≥70 target is for a booted NEXORIS install and has not yet been measured there | re-run `lynis audit system` on a booted install (KVM/hardware) and record the real index before release |
| H4 | The Settings → Security page reads status and can rebuild the AIDE database and toggle automatic updates, but does **not** yet add firewall *exceptions* (open a port/allow a host) from the UI | Phase 9: a reviewed helper action for scoped nftables exceptions |
| H5 | Disk encryption (LUKS) is verified end-to-end under QEMU: a scripted Calamares install with "Encrypt system" enabled, an offline check that the root partition is a LUKS1 `crypto_LUKS` container, and a boot that reaches the greeter only after the initramfs passphrase is entered (`scripts/validation/luks_install_test.py`). It has **not** been tested under KVM or on hardware, nor with a detached header or TPM auto-unlock | manual retest on KVM/hardware before release |

## Build

| # | Issue | Status |
|---|---|---|
| B1 | ISO build is not bit-for-bit reproducible (mirror state, live-build timestamps); the NEXORIS `.deb`s are | Phase 9: snapshot.debian.org pinning |
| B2 | ~~OVA production designed but not implemented~~ | **resolved in Milestone 2**: `scripts/vm/export_vm.py` (qemu-img + generalize; Packer not needed) |
| B3 | Boot tests run under QEMU TCG when KVM is unavailable: slow, and timing-sensitive | acceptable for CI; use KVM runners for releases |
| B5 | The live-build `contrib` area pulls firmware *installer* packages (e.g. `firmware-b43-installer`) that download from third-party hosts at install time; builds behind an allow-listed proxy fail | `contrib` is excluded; a test enforces it |
| B6 | `boot_test.py serial` relies on journald forwarding to the serial console; under TCG the live system needs ~5–10 min to reach `graphical.target` | use KVM runners for routine CI |
| B7 | Under TCG, `plasma-ksplash.service` hits its 40 s start timeout (the desktop is not ready in time); the session still starts. ksplash was verified to load Breeze's splash with the NEXORIS global theme | re-check under KVM |
| B4 | VMware Workstation and VirtualBox have not been tested by the project yet; the OVA/VDI are validated structurally and booted in QEMU on the hardware they declare (EFI, AHCI, e1000) | manual test cases V-VMW-1, V-VBX-1 |
| B8 | A full installation test takes ~75 min under TCG; a host restart kills the test VM | run on KVM runners; `vmctl` uses `cache=writeback` so completed guest writes survive |
| B9 | ~~The Milestone 2 ISOs predate the APT update-stamp hook~~ | **resolved**: included in the Milestone 3 Core ISO (dashboard showed "index refreshed 2 min ago" on the installed system) |
| B10 | ~~The Milestone 2 ISOs lock the live session's screen after 5 min~~ | **resolved** in the Milestone 3 Core ISO (the live session stayed unlocked through a ~75 min installation) |
| B11 | The Offensive ISO, OVA and VDI were not rebuilt in Milestone 3: they still carry Milestone 2 behaviour (KDE Welcome Center, Breeze login screen, live screen lock) | rebuild with the next release |
| B12 | Container image pulls could only be tested in the VM after trusting this build machine's TLS-intercepting proxy CA in the throwaway test VM | inherent to the build environment; a normal network needs no extra CA |
| B13 | **`nexoris-aide-init` builds the AIDE baseline very slowly under QEMU TCG** — `aideinit` scans the whole installed system, so on the emulated install test the service was still `activating` when the boot check ran (reported as one test failure). The mechanism is verified (service enabled and running on first boot) and the full AIDE init/check/tamper cycle was verified in Debian 13; only the first-boot completion time is a TCG artifact | re-verify DB completion on a KVM/hardware install; run `aideinit` with KVM for routine CI |
| B14 | Current Trixie Calamares mounts the install target under `/tmp/user/0/calamares-root-XXXX` instead of `/tmp/calamares-root-XXXX`; a build against a moved-forward mirror can shift such runtime paths | `nexoris-efi-fallback` now matches the mount wherever it is (regression-tested); watch for similar path assumptions on mirror updates |

## Distribution (Milestone 7)

| # | Issue | Status |
|---|---|---|
| D1 | **The NEXORIS APT archive is not yet publicly hosted**, so the shipped `/etc/apt/sources.list.d/nexoris.sources` is `Enabled: no`. The builder (`build_apt_repo.py`) and the verifier (`verify_apt_repo.py`, 5/5 incl. tamper rejection) are complete; only hosting is missing | enable the source and set `URIs:` once the archive is hosted (see RELEASE.md §4) |
| D2 | **The committed `config/apt/nexoris-archive-keyring.gpg` is a development key**; its private half is a throwaway and is intentionally not retained. Likewise `sign_release.py`/`build_apt_repo.py` sign with a `--generate-key` throwaway in CI | before release, generate the production key **offline**, export its public half over the committed keyring, and sign the real archive and `SHA256SUMS` with it |
| D3 | **Signed `SHA256SUMS` and the APT repository were exercised on this build machine**, not as part of a hosted release. `sign_release.py` ran over the real Core and Offensive ISOs (core hash matches the recorded `.sha256`); `verify_apt_repo.py` served a repo over localhost | re-run against the hosted archive and the final published artifacts |
