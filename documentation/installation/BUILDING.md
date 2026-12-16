# Building NEXORIS OS images

## Build host

Debian 13 (trixie), amd64, root access, ~25 GB free disk per profile, network access to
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

## Packages only

```sh
scripts/packaging/build_debs.py              # all four nexoris-* packages → build/dist/debs/
scripts/packaging/build_debs.py nexoris-control-center
```
