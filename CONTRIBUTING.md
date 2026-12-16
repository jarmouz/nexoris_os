# Contributing to NEXORIS OS

## Ground rules

1. **No simulated data.** Dashboards and status views measure the real system or say "Unknown" and why.
2. **Never claim what was not tested.** Pull requests state which tests were run and where (host OS, VM, hypervisor).
3. **Debian first.** Prefer a Debian 13 package. If none exists, use a per-user install (pipx, go, cargo, git)
   or an official OCI image. Never `sudo pip install`, never add third-party APT repositories by default.
4. **No shell strings.** Commands are argv lists built from catalog data. User input never reaches a command line.
5. **Privilege stays in the helper.** New privileged operations are new, validated helper actions with tests.

## Adding a tool

1. Add an entry to the matching `tools/catalog/<category>.yaml` (the schema is in `nexoris_cc/catalog.py`).
2. Run `scripts/validation/verify_debian_packages.py` if it is an `apt` tool. It must exist in trixie and ship
   the listed `binaries`.
3. Regenerate the matrix: `scripts/docs/gen_tool_matrix.py`.
4. `python3 -m pytest`.

Required fields: licence (SPDX, or `NOASSERTION` when unknown — never guess), official source, tier, risk
class and maintenance status. Offensive tools (`intrusive`/`exploit`) can never be tier `core`.

## Commit style

Imperative subject, at most 72 characters, body explaining *why*. One logical change per commit.

## Tests

| Suite | Path | Needs |
|---|---|---|
| Control Center unit, security and GUI (offscreen) | `applications/nexoris-control-center/tests` | PySide6, psutil, PyYAML, jsonschema |
| Build config, packaging, reproducibility, shellcheck | `tests/build` | dpkg-deb, shellcheck (optional) |
| Security configuration | `tests/security` | nft (optional), sshd (optional) |
| ISO static validation | `scripts/validation/validate-iso.sh` | xorriso, squashfs-tools, mtools |
| Boot tests | `scripts/validation/boot_test.py` | qemu-system-x86, ovmf |
