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

Each workspace lists its projects on the left; the selected project opens in tabs:

| Workspace | Tabs |
|---|---|
| Pentest | Overview · Assets · Scans · Findings · Evidence · Report |
| Red Team | Overview · Rules of Engagement · Campaigns · Findings · Evidence · Report |
| DFIR | Overview · Evidence & custody · Analysis · Timeline · Report |
| OSINT | Overview · Collection · Evidence · Report |

### Authorisation and scope (Overview)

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

`check` exits with status 3 if any target is out of scope, so scripts can stop on it. The project's
status, client, dates and authorisation can be edited on Overview; a **closed** or **archived** project
cannot launch scans.

### Pentest: scans, assets and findings

![Scans tab](screenshots/ws-pentest-scans.png)

| Profile | Intensity | Command (as your user) |
|---|---|---|
| Host discovery | safe | `nmap -sn` |
| Top 1000 TCP ports + service versions | active | `nmap -sT -sV --version-light --top-ports 1000` |
| All 65535 TCP ports | active | `nmap -sT -p-` |
| Default safe NSE scripts | active | `nmap -sT -sV --script "default and safe"` |
| Nuclei templates without DoS, fuzzing or intrusive checks | active | `nuclei -exclude-tags dos,fuzz,intrusive -no-interactsh -rate-limit 50` |
| Web technology fingerprint | safe | `whatweb -a 1` |

Before a scan starts, NEXORIS checks every target against the scope: a CIDR must lie entirely inside
one in-scope range, and excluded addresses inside it are passed to nmap with `--exclude`. A host name
whose DNS answer falls in an exclusion is refused. Pentest and Red Team projects also need an
authorisation reference and must be inside the engagement window, and a Red Team project needs valid
Rules of Engagement. The confirmation dialog shows the exact command; the launch, or the refusal, is
logged.

Scans run as your user, without root: nmap uses TCP connect scans, so SYN, UDP and OS-detection scans
are not offered. When a scan ends, its output is hashed and kept as evidence, and hosts, open ports and
nuclei results are imported into **Assets** and **Findings**. **Import scan results** on Assets accepts
Nmap XML, nuclei JSONL and WhatWeb JSON produced elsewhere; out-of-scope hosts are skipped.

![Findings tab](screenshots/ws-pentest-findings.png)

A finding has a title, severity, status (open, confirmed, remediated, accepted, false positive),
affected asset, CVSS 3.1 vector (the base score is computed as you type, following the FIRST
specification), ATT&CK technique IDs, description, impact, remediation and references. **Attach
evidence** links a file to it.

### Red Team: Rules of Engagement and campaigns

![Campaigns tab](screenshots/ws-redteam-campaigns.png)

- **Rules of Engagement**: record the signed document (it is hashed and kept as evidence), its validity
  dates, the emergency contact and restrictions. Without RoE valid today, NEXORIS refuses scans,
  Atomic execution plans and Caldera imports for the engagement.
- **Campaigns**: browse MITRE ATT&CK Enterprise 20.1 offline (bundled), search by ID or name, filter by
  tactic, and add techniques to the campaign, optionally against a target host, which must be in scope.
  Record each outcome (planned, executed, detected, prevented, skipped) and notes; the coverage line
  shows the detection rate of executed techniques.
- **Atomic Red Team**: with Atomic Red Team installed (Tool Manager), selecting a technique lists its
  atomic tests. Tick the tests to run, then **Export Atomic plan** writes an Invoke-AtomicRedTeam
  PowerShell script (prerequisites, tests, cleanup) as evidence. NEXORIS never runs it.
- **MITRE Caldera**: **Import from Caldera** asks for the server URL and API key, lists operations and
  imports an operation's links as executed (or skipped) techniques. Only `http://` on the local machine
  or `https://` to an in-scope host is accepted. The key is stored in `~/.config/nexoris/caldera.json`
  (mode 0600).
- **Export Navigator layer** writes an ATT&CK Navigator layer coloured by outcome.

### DFIR: evidence, custody, analysis and timeline

![Evidence and custody](screenshots/ws-dfir-evidence.png)

**Add evidence** hashes the item (SHA-256), keeps a read-only copy in the case folder (untick *Keep a
read-only copy* for large images, which are then hashed in place), and opens a chain of custody with an
*acquired* event. Each custody event is hash-linked to the previous one; **Verify all** re-hashes every
item and checks every chain.

| Analysis | Tool and options |
|---|---|
| Partition table | `mmls` |
| File system details | `fsstat -o <sector offset>` |
| File system timeline | `fls -r -m / -o <offset>` then `mactime -b … -d -y -z UTC` |
| Memory analysis | Volatility 3 (`vol -q -r json -f`), plugins from a fixed list: windows.info, pslist, pstree, cmdline, netscan, malfind; linux.pslist, linux.bash; banners |
| Metadata | `exiftool -json -n` |

Analyses run as your user on the stored copy, which is re-hashed first. Each output becomes an
evidence item, and the source item gets an *analyzed* custody event with the exact command and the
output's hash. The file-system timeline is loaded into **Timeline**; **Import timeline CSV** also reads
Sleuth Kit `mactime -d -y` CSV, Plaso dynamic CSV and l2tcsv.

![Timeline](screenshots/ws-dfir-timeline.png)

### OSINT: passive collection

![Collection](screenshots/ws-osint-collection.png)

For a domain in the investigation's scope: **DNS records** (A, AAAA, MX, NS, TXT, SOA, CAA from public
DNS), **Certificate transparency** (crt.sh) and **Subdomains** (subfinder's passive sources, if
installed). Results outside the scope are flagged and not investigated further. **Add in-scope
hostnames to assets** carries discoveries forward; **Export JSON + CSV** writes both files as evidence.

### Reports

**Generate PDF report** assembles the project: authorisation, scope, Rules of Engagement, testing
activity, assets and services, findings, campaigns, collected OSINT, timeline (first 300 events),
evidence register (every item re-hashed while the report is built), chains of custody (DFIR) and the
activity log. The PDF is written to the project's `reports/` folder (mode 0600), hashed and recorded
as evidence. Hashes and identifiers can be copied out of the PDF exactly.

## Learning Center

![Learning Center](screenshots/learn.png)

- **Guides**: authorisation and scope, and the Pentest, Red Team, DFIR and OSINT workflows.
- **Exercises** against local targets only: scan a service on 127.0.0.1, plan a detection exercise
  with ATT&CK, examine a disk image with a deleted file (built with a few commands, no root), and map
  the public DNS of a domain you own.
- **Reference**: the MITRE ATT&CK knowledge base (offline: techniques, sub-techniques, platforms,
  mitigations), the OWASP Top 10 (2021), methodologies and standards (OWASP WSTG, ASVS, NIST SP 800-115,
  PTES, NIST SP 800-61r3, 800-86, D3FEND, CISA KEV) and the official documentation of every catalog
  tool.

## Isolated Lab

![Isolated Lab](screenshots/lab.png)

Disposable, deliberately vulnerable targets for practice — isolated by construction, never reachable
from the network. See [LAB-NETWORKING.md](LAB-NETWORKING.md) for the isolation model in full.

- **Container labs** (rootless Podman by default; Docker supported): **OWASP Juice Shop**,
  **OWASP WebGoat** (+ WebWolf), **DVWA** (+ MariaDB), and an **Active Directory training domain**
  (`NEXLAB.LOCAL`) — a Samba 4 domain controller with weak accounts plus an attack box
  (nmap, Impacket, ldap/smb/kerberos tools, John). Images are pinned by digest; the first deploy
  pulls or builds them.
- **Deploy / Start / Stop / Reset**: deploy pulls images and starts the lab; reset wipes its data and
  recreates it from the pinned images. Each vulnerable target asks for confirmation first.
- **Snapshot / Restore**: save and restore a lab's state (committed images + exported volumes, hashed).
  Not available for Juice Shop, which rebuilds its database at every start.
- **Open in browser / URLs**: the web labs are served on `127.0.0.1` only.
- **Verify isolation**: checks the lab network is internal (bridge `nxlab0`, no route out), that every
  published port is bound to `127.0.0.1`, and — from a throw-away probe container — that there is no
  host reachability, no internet egress, no outside DNS and no default route.
- **Create practice project**: makes a Pentest project scoped to `127.0.0.1`, so the workspace's
  scope check lets you scan the lab and nothing else.
- **Terminal**: `nexoris-lab` controls the same labs from the shell (`nexoris-lab up webgoat`,
  `nexoris-lab verify`, `nexoris-lab shell ad-lab`, …).
- **VM lab**: `nexoris-lab-vm fetch && nexoris-lab-vm run` downloads, verifies and boots
  **Metasploitable 2** under QEMU with restricted networking (services forwarded to `127.0.0.1` only).

## Security (Settings)

![Security settings](screenshots/settings.png)

The **Security** page shows the live state of the system's defences and lets you act on a few of them.
Everything that needs root goes through the audited `nexoris-helper` (one polkit prompt per action);
the page never runs a shell.

- **Firewall** — whether the nftables service is active and the NEXORIS ruleset (`inet nexoris`) is
  loaded, read live from the kernel through the helper.
- **AppArmor** — whether AppArmor is an active LSM and how many profiles are in enforce vs complain,
  including the `nexoris-helper` profile. (That profile ships in complain mode for now — see
  [KNOWN-ISSUES](../architecture/KNOWN-ISSUES.md) H1.)
- **File integrity (AIDE)** — runs `aide --check` against the baseline built on first boot and reports
  whether anything under the watched NEXORIS paths changed. **Rebuild baseline** (confirm-gated)
  re-creates the database after you have made legitimate changes.
- **Audit** — whether the kernel audit subsystem is enabled, with the current backlog/lost counters.
- **Automatic updates** — whether unattended security upgrades are enabled.

What the page does **not** do yet: add firewall exceptions (open a port / allow a host) from the UI —
edit `/etc/nexoris/nftables.nft` for now. Moving the helper profile to enforce is tracked for a later
phase.

## Where data lives

| Data | Location |
|---|---|
| Projects, scope, findings, evidence index, activity log | `~/.local/share/nexoris/nexoris.db` (mode 0600) |
| Per-project files: scan outputs, evidence copies, analysis outputs, exports, reports | `~/.local/share/nexoris/projects/<project UUID>/` (mode 0700) |
| Caldera connection | `~/.config/nexoris/caldera.json` (mode 0600) |
| Per-user git tools | `~/.local/share/nexoris/tools/` |
| Lab snapshots | `~/.local/share/nexoris/lab/snapshots/<app>/<name>/` (mode 0700) |
| Metasploitable VM | `~/.local/share/nexoris/lab/vm/metasploitable2/` |
| Terminal session recordings (`nxrecord`) | `~/.local/share/nexoris/recordings/` (+ `.sha256`) |
| System tool catalog (read-only) | `/usr/share/nexoris/catalog/` |
| Helper audit trail | system journal: `journalctl -t nexoris-helper` |
