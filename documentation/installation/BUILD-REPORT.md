# Build and test reports

Every result in these reports comes from a command that ran; nothing is extrapolated. Re-run the
commands in [BUILDING.md](BUILDING.md) to reproduce them. Host for both milestones: Ubuntu 24.04
container, 4 vCPU, 15 GiB RAM, **no KVM** (QEMU TCG emulation, 10–30× slower than KVM).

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
