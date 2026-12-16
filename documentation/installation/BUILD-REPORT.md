# Build and test report — Milestone 1, Core ISO

This report covers what was **actually executed** for the Milestone 1 Core image, and what was not.
Every result below comes from a command that ran; nothing is extrapolated. Re-run the
commands in [BUILDING.md](BUILDING.md) to reproduce it.

Date: 2026-12-16 · Profile: `core` · Version: `1.0`

## Build environment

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

## Image

| Item | Value |
|---|---|
| File | `nexoris-core-1.0-amd64.hybrid.iso` (3.0 GiB; squashfs 2.9 GiB) |
| SHA-256 | `94d020920477562ee272d1b656d7c23d595bf7d92100e380e53f3575d7f210f3` |
| Packages | 2073 (manifest: `nexoris-core-1.0.packages`) |
| Base | Debian 13.8 trixie: kernel 6.12.122, systemd 257.13, Plasma 6.3.6, SDDM 0.21, Calamares 3.3.14 |
| Boot chain | ISOLINUX (BIOS), shim 16.1 → GRUB 2.12 signed (UEFI, Secure Boot) |
| Security baseline | nftables 1.1.3, AppArmor 4.1.0, auditd; no SSH server |

The `.iso` itself is not committed (generated output, `build/dist/`).

## Static checks (executed)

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

## Boot tests (executed, QEMU TCG)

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

## Defects found by these tests and fixed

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

## Not tested in this milestone

- Installation to disk with Calamares (needs an interactive or scripted installer run; Phase 9).
- VMware Workstation and VirtualBox (not available here; the OVA/Packer pipeline is designed, not built — B2, B4).
- Persistence on USB, real hardware, GPU, Wi-Fi firmware.
- The Offensive and Professional profiles (package lists verified against Debian 13; images not built).
- Tool installation from the Control Center inside the booted image (covered by unit tests and helper dry-runs only).
- Behaviour under KVM (timings above are TCG).

Known limitations found by these runs: the desktop installer launcher still reads
"Install Debian" (Calamares branding, K4), the boot splash is Plymouth's stock spinner (K5), and boot
menu entries use live-build's generic labels (K7). AppArmor is not active in the live session (K9). See [KNOWN-ISSUES.md](../architecture/KNOWN-ISSUES.md).
