# NEXORIS Control Center — user guide

Start it from the application menu (**System → NEXORIS Control Center**) or with `nexoris-control-center`
(`--page tools|pentest|redteam|dfir|osint|learn` opens a specific page).

## Dashboard

![Dashboard](screenshots/dashboard.png)

Every value is measured on the running system and refreshes every 5 seconds. Package updates and tool
detection refresh every 5 minutes, or with **Refresh now**.

| Card | Source |
|---|---|
| CPU, Memory, Storage, Network | psutil (`/proc`, `/sys`) |
| Firewall | `systemctl is-active nftables.service` (the NEXORIS ruleset is loaded by that unit) |
| AppArmor | `/sys/module/apparmor/parameters/enabled` and the kernel profile list |
| VPN | WireGuard/tun interfaces and active NetworkManager VPN connections |
| Updates | `apt list --upgradable` against the cached index, with the index age |
| System health | failed systemd units, memory and disk thresholds, firewall/AppArmor state |
| Installed security tools | the same detection as the Tool Manager |
| Recent activity | the local activity log (projects, scope changes, tool operations, authorisation acknowledgements) |

"Unknown" means the value could not be measured (for example, no systemd inside a container). The
dashboard never shows placeholder numbers.

## Security Tool Manager

![Tool Manager](screenshots/tools.png)

* **Browse** by category, **★ Favorites**, **Installed** or **Updates available**, filter by tier,
  and search across names and descriptions (all words must match).
* Click ☆ in the first column to toggle a favorite.
* The detail panel shows the licence (linked to its SPDX text), maintenance status, the installed and
  latest versions, **dependencies** (the Debian `Depends` line, or the toolchain a per-user install
  needs), **provenance** (where the tool comes from and what was verified) and the **exact command**
  that will run.
* **Install / Update / Remove**:
  * Debian packages run through `pkexec` and the NEXORIS helper. You authenticate as an administrator,
    and the helper only accepts packages listed in the system catalog.
  * pipx, go, cargo and git tools install into your home directory, without root.
  * Container tools are pulled into your rootless Podman image store.
  * **Upstream releases** (Trivy, Grype, Sliver) install through `nexoris-release`, without root:
    it downloads the latest GitHub release over HTTPS from GitHub hosts only, verifies it — against
    the release's SHA-256 checksum file (Trivy, Grype), or a minisign signature checked with the
    public key pinned in the catalog (Sliver) — and refuses anything that does not verify. Binaries go
    to `~/.local/share/nexoris/releases/<tool>/<version>/`, are linked into `~/.local/bin`, and
    `manifest.json` records the release, file hashes and verification. A checksum file proves the
    download matches the release, not who published it; the detail panel says which applies.
    You can also run it in a terminal: `nexoris-release install|update|remove|status|latest trivy`.
  * Releases without a recipe (Autopsy, Velociraptor) and vendor software show instructions.
* **Check for updates** compares installed tools with their source: the APT cache for Debian
  packages (refresh it first), PyPI, the Go module proxy (for the module the binary was built from),
  crates.io, GitHub releases and the upstream git HEAD. Tools with a newer version are marked ↑ and
  listed under **Updates available**; **Update** installs it. Container images and vendor software
  are not tracked.
* Tools classed **intrusive** or **exploit** ask you to confirm authorised use before installing.
  The confirmation is recorded in the activity log.

## NEXORIS Welcome

At login, **NEXORIS Welcome** (`nexoris-welcome`) shows the responsible-use terms, a live check of
this system — firewall, AppArmor, Secure Boot and pending updates, all read from the system — and
shortcuts: *Install NEXORIS OS* (live session), the Control Center, account settings (to change a
published VM password) and the Learning Center. Untick **Show this window at login** to stop it
opening; start it again from the application menu. It replaces KDE's Welcome Center, which NEXORIS
turns off.

## Workspaces (Pentest, Red Team, DFIR, OSINT)

![Pentest workspace](screenshots/pentest.png)

1. **New project**: name, client, authorisation reference and authoriser (required, except for
   internal DFIR cases), and the engagement window.
2. **Authorised scope**: add IPs, CIDR ranges, domains, `*.wildcard` domains or `https://` URLs, either
   **In scope** or **Exclude**. Exclusions always win. Ranges wider than /16 (IPv4) or /48 (IPv6) need
   confirmation. Multicast and reserved ranges are rejected.
3. **Check a target** before touching it. The terminal has the same check:

```sh
nexoris-scope list
nexoris-scope -p "Example perimeter assessment" check 203.0.113.10 portal.example.com
export NEXORIS_PROJECT="Example perimeter assessment"
nexoris-scope filter < candidate-hosts.txt > in-scope.txt     # drops and explains out-of-scope lines
```

`check` exits with status 3 if any target is out of scope, so scripts can stop on it.

## Learning Center

![Learning Center](screenshots/learn.png)

Methodologies (OWASP WSTG, ASVS, NIST SP 800-115, PTES), adversary knowledge (MITRE ATT&CK, D3FEND,
CISA KEV), incident response references (NIST SP 800-61r3, 800-86) and the official documentation of
every catalog tool.

## Where data lives

| Data | Location |
|---|---|
| Projects, scope, findings, evidence index, activity log | `~/.local/share/nexoris/nexoris.db` (mode 0600) |
| Per-user git tools | `~/.local/share/nexoris/tools/` |
| Terminal session recordings (`nxrecord`) | `~/.local/share/nexoris/recordings/` (+ `.sha256`) |
| System tool catalog (read-only) | `/usr/share/nexoris/catalog/` |
| Helper audit trail | system journal: `journalctl -t nexoris-helper` |
