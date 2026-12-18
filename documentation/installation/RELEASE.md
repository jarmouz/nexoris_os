# NEXORIS OS — Release Guide

*NEXORIS OS — Master the Cyber Domain.*

This document describes what a NEXORIS OS release contains, how to verify and
install it, how the NEXORIS package repository works, and the checklist the
maintainers run before publishing. For step-by-step install instructions see
[INSTALLATION.md](INSTALLATION.md); to build from source see
[BUILDING.md](BUILDING.md).

---

## 1. Editions

NEXORIS OS is built from the same tree in three editions. The edition decides
which catalog tools are preinstalled (see `build/live-build/profiles.yaml` and
`documentation/architecture/TOOL-MATRIX.md`); the desktop, Control Center,
hardening and branding are identical.

| Edition | Tiers included | Risk classes | Preinstalled tools (apt) | Audience |
|---|---|---|---|---|
| **Core** | core | passive | 17 (19 pkgs) | Everyday use; add tools on demand from the Tool Manager |
| **Offensive** | core, optional | all | 38 (41 pkgs) | Pentest / Red Team with the common toolset preloaded |
| **Professional** | core, optional, advanced, hardware | all | 42 (45 pkgs) | Full Debian-packaged toolset, including advanced and hardware-dependent tools |

Counts are the Debian-packaged (`apt`) tools baked in, out of 82 in the catalog; the other 40 (containers,
pipx, Go/Rust/Git builds, verified vendor releases) install on demand in any edition.

Tools that Debian does not package (Burp Suite, BloodHound CE, Caldera, Sliver,
nuclei, subfinder, …) are **not** baked into any edition. They are listed in the
catalog and installed on demand through the Control Center's Tool Manager with
checksum/signature verification (`method: release`), as containers, or as
documented manual installs.

---

## 2. Artifacts

A release publishes, per edition:

- `nexoris-<edition>-<version>-amd64.hybrid.iso` — hybrid BIOS+UEFI live/install ISO.
- `nexoris-<edition>-<version>-amd64.ova` — OVA for VMware Workstation / VirtualBox.
- `nexoris-<edition>-<version>-amd64.vdi` — VirtualBox disk (from the install export pipeline).
- `nexoris-<edition>-<version>.packages` — exact package manifest baked into the image.

And, once per release directory:

- `SHA256SUMS` — checksums of every artifact above.
- `SHA256SUMS.gpg` / `SHA256SUMS.asc` — detached and clearsigned signatures of `SHA256SUMS`.
- `nexoris-release-key.asc` — the public release key (for first-time import; also published out of band).

The ISOs and VM images are large and are **not** stored in git; rebuild them
with `scripts/build/build-iso.sh` and the export pipeline, or download them from
the release page.

---

## 3. Verifying a download

Checksums prove a download is **intact**; the signature proves it is
**authentic** (really from NEXORIS). Always check the signature, not just the sum.

```sh
# One-time: import the release key and confirm its fingerprint out of band.
gpg --import nexoris-release-key.asc

# Verify the manifest is signed by that key, then every checksum:
scripts/release/sign_release.py --verify --dir . --keyring nexoris-release-key.asc
```

`--verify` exits non-zero if the signature is bad or any present artifact fails
its checksum; artifacts absent from your download are reported and skipped (a
mirror may carry only some images). Without the helper script, the equivalent is:

```sh
gpg --verify SHA256SUMS.gpg SHA256SUMS   # must say "Good signature"
sha256sum --ignore-missing -c SHA256SUMS
```

> The signing/verification mechanism is exercised end-to-end in CI
> (`tests/release/test_sign_release.py`) and was run against the real Core and
> Offensive ISOs. The **production** release key is held offline; development
> builds are signed with a throwaway key (`--generate-key`).

---

## 4. The NEXORIS APT repository

What makes NEXORIS a distribution you can update, rather than a one-off image,
is a signed package repository for the NEXORIS packages (Control Center,
branding, hardening, terminal, installer).

- Build it with `scripts/release/build_apt_repo.py --debs build/dist/debs --out
  build/dist/repo --gnupghome <offline-keyring>`. This produces a standard
  Debian archive: signed `Release`/`InRelease`/`Release.gpg`,
  `Packages{,.gz,.xz}`, and a `pool/`. Pass `--generate-key` for CI/local use.
- Verify it with `scripts/release/verify_apt_repo.py` (serves the repo locally,
  points apt at it through a `Signed-By` keyring, and confirms `apt update` and
  download succeed while a tampered index is **rejected** — 5/5).

Every image already ships:

- `/usr/share/keyrings/nexoris-archive-keyring.gpg` — the archive public key.
- `/etc/apt/sources.list.d/nexoris.sources` — a deb822 source with
  `Signed-By:` the keyring, shipped **`Enabled: no`**.

The source is disabled because the archive is **not yet publicly hosted**, and
the committed keyring is a **development** key. To go live:

1. Generate/hold the production signing key offline; export its public half with
   `build_apt_repo.py` and replace `config/apt/nexoris-archive-keyring.gpg`.
2. Publish the archive and set `URIs:` in `nexoris.sources` to its URL.
3. Flip `Enabled: no` → `Enabled: yes`. Clients then `sudo apt update` and
   receive NEXORIS package updates, verified against the keyring only (no
   `apt-key`, no system-wide trust).

---

## 5. Default credentials

VM images and the live session ship with a published login — **`nexoris` /
`nexoris`** — and passwordless `sudo` for first setup. On a VM image the user is
required to change the password at first login. An installed-to-disk system uses
the account and password chosen in the installer. Never expose a NEXORIS VM with
the default credentials to an untrusted network.

---

## 6. Release checklist

The ordered procedure for cutting a NEXORIS OS release. Run every step on a Debian 13
host; use a KVM-capable host so the boot/install tests are not limited to TCG emulation.

**Prepare**
- [ ] Pick the version `X.Y`; update it where it is defined (`scripts/build/build-iso.sh`,
      `scripts/packaging/build_debs.py`) and in the docs that name `1.0`.
- [ ] `git` tree clean on `main`, CI green; draft the release notes and update
      [KNOWN-ISSUES.md](../architecture/KNOWN-ISSUES.md).
- [ ] Run the full test suite: `python3 -m pytest` (repo root) and
      `cd applications/nexoris-control-center && QT_QPA_PLATFORM=offscreen python3 -m pytest -q`.

**Build**
- [ ] `sudo scripts/build/build-iso.sh core` — then `offensive`, then `professional`.
- [ ] For each ISO: `scripts/validation/validate-iso.sh <iso>` passes (build checks green,
      NEXORIS verify hook OK).

**Test (KVM)**
- [ ] Each ISO: `scripts/validation/boot_test.py <iso> uefi-sb` and `... bios` reach the desktop.
- [ ] Core (at least): `scripts/validation/install_test.py --iso <iso> --work DIR` installs and the
      installed system passes inspection (zsh shell, firewall active, AppArmor, AIDE baseline built).
- [ ] `scripts/validation/luks_install_test.py` passes (full-disk encryption).
- [ ] Measure Lynis on a booted install (target ≥ 70) and confirm AppArmor is in **enforce**.
- [ ] Manual: boot/install on real **VMware Workstation** and **VirtualBox**, and on at least one
      physical machine (UEFI Secure Boot + legacy BIOS); check USB persistence.

**VM images**
- [ ] Produce OVA/VDI from an installed disk (`scripts/vm/export_vm.py`); import the OVA in both
      VMware and VirtualBox and confirm CPU/RAM/disk/NIC descriptors and first boot.

**Package repository**
- [ ] Build the signed archive with the **offline** production key:
      `scripts/release/build_apt_repo.py --debs build/dist/debs --out build/dist/repo --gnupghome <offline>`.
- [ ] `scripts/release/verify_apt_repo.py` passes 5/5 (update, offered, download, tamper rejected, restore).
- [ ] Replace `config/apt/nexoris-archive-keyring.gpg` with the production public key; set `URIs:` in
      `config/apt/nexoris.sources` to the hosted URL and flip `Enabled: no` → `yes`; rebuild the images so
      they ship the production trust (re-run the build/test steps if the keyring changed).
- [ ] Publish the archive at that URL; from a clean install, `sudo apt update` sees the NEXORIS source and
      an `apt upgrade` of a bumped NEXORIS package succeeds.

**Sign and publish**
- [ ] Collect all artifacts (ISOs, OVA, VDI, `.packages`) into the release directory.
- [ ] `scripts/release/sign_release.py --dir <release> --gnupghome <offline>` → `SHA256SUMS`,
      `SHA256SUMS.gpg`, `SHA256SUMS.asc`, `nexoris-release-key.asc`.
- [ ] On a second machine, `scripts/release/sign_release.py --verify --dir <release> --keyring
      nexoris-release-key.asc` passes (and publish the key fingerprint out of band).
- [ ] Tag the release (`git tag -s vX.Y`), push the tag, upload artifacts to the release page, publish the
      release notes, and announce the key fingerprint.

---

## 7. Release status (current)

Verified by automation in this project (under QEMU/TCG emulation, no KVM):

- [x] Core ISO builds, passes `validate-iso.sh`, installs to disk, and boots
      under UEFI (Secure Boot enforced) and BIOS to a branded Plasma desktop.
- [x] Offensive ISO builds and boots.
- [x] Installed system: zsh default shell, firewall active, AIDE init on first
      boot, helper AppArmor profile present, LUKS full-disk encryption
      (`luks_install_test.py`, 22/22).
- [x] VM export pipeline produces OVA/VDI with correct hardware descriptors.
- [x] Signed `SHA256SUMS` over the real ISOs; signature + checksums verify;
      tamper and wrong-key are rejected.
- [x] Signed APT repository builds and verifies; tampered index rejected.
- [x] Archive keyring + disabled deb822 source shipped in the image.
- [x] Full test suite green (Control Center, packaging, release, security).

Still **pending** before a public release (tracked in
[KNOWN-ISSUES.md](../architecture/KNOWN-ISSUES.md)):

- [ ] Boot/install on **real VMware Workstation, VirtualBox and hardware** (only
      QEMU + structural OVA checks so far).
- [ ] Host the NEXORIS archive and enable the source with the production key.
- [ ] Lynis ≥ 70 and AIDE DB completion measured on a KVM/hardware install;
      AppArmor helper profile moved from complain to enforce.
- [ ] Legacy-BIOS install, manual partitioning and USB persistence test passes.
