# Building NEXORIS OS images

## Build host

Debian 13 (trixie), amd64, root access, ~25 GB free disk per profile (plus ~40 GB for the installation test and VM export), network access to
`deb.debian.org` and `security.debian.org`.

```sh
sudo scripts/installation/install-build-deps.sh
```

Other Debian-family hosts work if they provide trixie's `live-build` (20250505) and `debootstrap`
(≥ 1.0.141) plus `debian-archive-keyring`. Ubuntu's `live-build` is a different, older fork: do not use it.

## Build

```sh
sudo scripts/build/build-iso.sh core           # Core ISO
sudo scripts/build/build-iso.sh offensive      # Offensive ISO
sudo scripts/build/build-iso.sh professional   # Professional ISO
```

Output: `build/dist/iso/nexoris-<profile>-<version>-amd64.hybrid.iso`, its `.sha256` and the package
manifest. Work trees are in `build/work/<profile>/` with per-stage logs (`stage-bootstrap.log`,
`stage-chroot.log`, `stage-binary.log`).

| Variable | Default | Meaning |
|---|---|---|
| `NEXORIS_VERSION` | `1.0` | version in file names and ISO label |
| `NEXORIS_MIRROR` | `https://deb.debian.org/debian/` | mirror used during the build |
| `NEXORIS_BUILD_CA` | — | CA bundle for TLS-intercepting proxies, build-time only |
| `https_proxy` | — | proxy for apt inside the chroot (with `NEXORIS_BUILD_CA`) |
| `SOURCE_DATE_EPOCH` | last commit time | timestamp clamp for reproducible packages |

### Behind a TLS-intercepting proxy

```sh
sudo NEXORIS_BUILD_CA=/path/to/proxy-ca-bundle.pem https_proxy=http://proxy:3128 \
     scripts/build/build-iso.sh core
```

The CA is copied into the build chroot after debootstrap, excluded from the squashfs, and
`validate-iso.sh` fails the build if it or the proxy configuration appears in the image.

## Validate

```sh
scripts/validation/validate-iso.sh build/dist/iso/nexoris-core-1.0-amd64.hybrid.iso
scripts/validation/boot_test.py   build/dist/iso/nexoris-core-1.0-amd64.hybrid.iso serial
scripts/validation/boot_test.py   build/dist/iso/nexoris-core-1.0-amd64.hybrid.iso uefi-sb
scripts/validation/boot_test.py   build/dist/iso/nexoris-core-1.0-amd64.hybrid.iso bios
```

Boot tests need `qemu-system-x86` and `ovmf`; they use KVM when `/dev/kvm` is available and fall back to
(slow) TCG emulation.

### Installation test

```sh
sudo scripts/validation/install_test.py --iso build/dist/iso/nexoris-core-1.0-amd64.hybrid.iso --work /var/tmp/nx-install
```

Boots the live ISO in QEMU (UEFI), opens **Install NEXORIS OS** from the desktop and drives the
installer with the keyboard (erase disk, a refused system account name, then a valid account),
inspects the installed disk offline (`inspect_installed_disk.py`: partitions, accounts, packages,
services, GRUB, ESP) and boots it with Secure Boot enforced and an empty boot-entry store, so the
firmware must use the shim fallback loader. Results: `install-test.json`, screenshots in `shots/`.
Needs about 15 GB in the work directory and `mtools`; about 75 minutes under TCG.
`scripts/validation/vmctl.py` is the underlying VM driver and can be used by hand (`vmctl.py --help`).

## Virtual machine images

```sh
sudo scripts/vm/export_vm.py /var/tmp/nx-install/disk.qcow2 --name nexoris-core-1.0
```

Generalizes a copy of an installed disk (new machine ID at first boot, VM account `nexoris`/`nexoris`,
hostname `nexoris-vm`, logs removed) and writes `build/dist/vm/`: the OVA (OVF 1.0 + streamOptimized
VMDK + SHA-256 manifest), a VDI with a `VBoxManage` script, and `SHA256SUMS`. Needs about 25 GB free
while it runs. The input disk is not changed.

## Packages only

```sh
scripts/packaging/build_debs.py              # all four nexoris-* packages → build/dist/debs/
scripts/packaging/build_debs.py nexoris-control-center
```

## Workspace end-to-end check

On a NEXORIS system, or a Debian 13 system with the `nexoris-control-center` package installed and
`nmap`, `sleuthkit`, `e2fsprogs`, `fdisk` and `poppler-utils` present, as an ordinary user:

```sh
python3 -I scripts/validation/e2e_workspaces.py --out ~/e2e --screenshots
# Optional: point it at an Atomic Red Team checkout to include the execution-plan check
NEXORIS_ATOMICS_DIR=~/atomic-red-team/atomics python3 -I scripts/validation/e2e_workspaces.py --out ~/e2e
```

Everything stays on the machine: the scan target is a throw-away web service on 127.0.0.1, the DNS
zone is served from 127.0.0.1 and the disk image is built on the spot. The script prints one line per
check and exits non-zero at the first failure.

## Isolated-lab end-to-end check

On a NEXORIS system, or a Debian 13 system with Podman (rootless) and `nmap`, as an ordinary user:

```sh
python3 -I scripts/validation/e2e_lab.py --app webgoat
```

It deploys the lab, checks its health and runs the isolation self-test, creates a scope-enforced
Pentest practice project, scans the lab's loopback port through the workspace and imports the
results, then resets and removes the lab. The first run pulls the image. It prints PASS/FAIL per
check and exits non-zero on any failure. The bundled labs are `juice-shop`, `webgoat`, `dvwa` and
`ad-lab`; `nexoris-lab list` shows them and their state.
