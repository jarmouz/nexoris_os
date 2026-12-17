# NEXORIS OS installer configuration (Calamares)

Installed to `/usr/share/nexoris/installer/` by the `nexoris-installer` package and used with
`calamares -c /usr/share/nexoris/installer`. With `-c`, Calamares reads **only** this directory
(settings, module configuration, branding, `qml/`), so the NEXORIS installer is self-contained and
Debian's `/etc/calamares` conffiles are left untouched.

The install sequence and several module configurations are adapted from Debian's
`calamares-settings-debian` (ISC licence, © Jonathan Carter); Debian's helper scripts
(`sources-media`, `bootloader-config`, …) are used unchanged from that package.

Differences from Debian's configuration:

| File | Change | Why |
|---|---|---|
| `settings.conf` | `branding: nexoris` | NEXORIS identity |
| `modules/bootloader.conf` | `efiBootloaderId: debian` | Debian's **signed** GRUB has `/EFI/debian` built in; any other directory breaks Secure Boot |
| `modules/partition.conf` | erase-disk preselected, ext4 default, LUKS offered | one-step installs; encryption available |
| `modules/users.conf` | 12-character / 3-class password rule, zsh, no root password, no autologin | matches `/etc/security/pwquality.conf.d/50-nexoris.conf` |
| `modules/welcome.conf` | 37 GiB (≈ 40 GB) disk and 3.5 GiB RAM minimum; no support URLs | spec minimum (40 GB / 4 GB; firmware reserves part of the RAM) |
| `modules/packages.conf` | also removes `nexoris-installer` and `calamares` | live-only software does not belong on the installed system |
