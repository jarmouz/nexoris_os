# Contributing to NEXORIS OS

Thanks for helping build NEXORIS OS. Start with [README.md](README.md) and the
[architecture](documentation/architecture/ARCHITECTURE.md); the
[build report](documentation/installation/BUILD-REPORT.md) records what has actually been
built and tested, and [KNOWN-ISSUES.md](documentation/architecture/KNOWN-ISSUES.md) lists
open limitations — a good source of first contributions. For how a release is cut, see the
checklist in [RELEASE.md](documentation/installation/RELEASE.md).

## Development setup

You need a Debian 13 (trixie) host or VM; most work is done outside a full build.

```sh
# Control Center + test dependencies
sudo apt install python3-pyside6.qtwidgets python3-psutil python3-yaml python3-jsonschema \
                 python3-defusedxml python3-dnspython qt6-svg-plugins fonts-dejavu-core \
                 gpg dpkg-dev shellcheck

# Run the Control Center from a checkout
cd applications/nexoris-control-center && python3 -m nexoris_cc

# Run the full test suite (from the repository root)
python3 -m pytest
```

Building ISOs/VM images is only needed for build or packaging changes and wants a dedicated
host — see [documentation/installation/BUILDING.md](documentation/installation/BUILDING.md).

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

## Branches and pull requests

- Branch off `main`; name it `claude/<topic>` or `<yourname>/<topic>`. Don't commit to `main` directly.
- Keep the branch focused. Rebase on `main` before opening the PR; resolve conflicts yourself.
- A PR must: say **which tests you ran and where** (host OS, VM, hypervisor — paste the summary line),
  update docs for any user-visible change, and add or extend tests for new behaviour.
- Don't commit build output or secrets: `build/dist/`, `build/work/`, generated `.deb`s, GPG **private**
  keys. The committed archive keyring is a *public* development key only (see RELEASE.md §4).
- CI does not exist yet, so a green local `python3 -m pytest` is the gate — state its result in the PR.

## Tests

`python3 -m pytest` from the repository root runs the Control Center and `tests/` suites (see `pytest.ini`).
Tests marked `network` (they reach real PyPI/Go/crates) are deselected by default; run them with `-m network`.

| Suite | Path | Needs |
|---|---|---|
| Control Center unit, security and GUI (offscreen) | `applications/nexoris-control-center/tests` | PySide6, psutil, PyYAML, jsonschema, dnspython |
| Build config, packaging, reproducibility, shellcheck | `tests/build` | dpkg-deb, shellcheck (optional) |
| Security configuration | `tests/security` | nft (optional), sshd (optional) |
| Release: signed `SHA256SUMS` sign/verify | `tests/release` | gpg, sha256sum |
| VM export (OVA/VDI descriptors) | `tests/virtualization` | qemu-img |
| ISO static validation | `scripts/validation/validate-iso.sh` | xorriso, squashfs-tools, mtools |
| Boot / install tests | `scripts/validation/boot_test.py`, `install_test.py` | qemu-system-x86, ovmf |

Do not report a test as passing unless you ran it; if a suite was skipped for a missing dependency, say so.

## Responsible use

NEXORIS OS ships offensive tooling. Contributions must keep offensive capability gated: nothing
`intrusive`/`exploit` in tier `core`, authorisation acknowledgement preserved, and workspace actions bound
to a defined scope. Do not add exploit payloads, live attack targets, or features whose only purpose is to
evade detection. The isolated lab stays isolated by default (no route off the lab network).

## Licence and sign-off

NEXORIS OS code is **GPL-3.0-or-later**; branding artwork in `config/branding` is **CC-BY-SA-4.0**. By
contributing you agree your contribution is licensed under those terms. Sign off each commit to certify the
[Developer Certificate of Origin](https://developercertificate.org/):

```sh
git commit -s      # adds a "Signed-off-by: Your Name <you@example.com>" trailer
```

Keep third-party tools out of the tree — reference them in the catalog with their own upstream licence
(SPDX); never vendor their source or guess a licence.
