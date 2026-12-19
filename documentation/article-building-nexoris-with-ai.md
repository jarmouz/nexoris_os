# Building a Linux distribution with an AI pair — what actually worked, and what didn't

*A field report on NEXORIS OS: a Debian 13 security distribution taken from an empty
folder to three bootable, installable, Secure-Boot ISOs — in about three days, with
every claim backed by a test that ran.*

---

## The one-line version

In ~3 days an AI coding agent — Claude Opus, in Claude Code — and I took a cybersecurity Linux
distribution from nothing to:
three bootable ISOs (Core, Offensive, Professional) that **install to disk and boot under
UEFI Secure Boot**, a 17,000-line native control plane, a 318-test suite, an isolated
container lab, a hardening baseline, a **signed APT repository**, and a **CI pipeline that
builds and publishes the ISOs from a clean machine** — now live as a downloadable `v1.0`
prerelease. 48 commits, 297 files, ~30,400 words of docs.

And — the part most "I built X with AI" posts leave out — a long, specific list of things it
**could not** do, because they were never tested on anything but an emulator.

That honesty is the whole point of this write-up. The interesting result isn't "AI built a
distro." It's *where the line fell* between what an agent can genuinely deliver and verify, and
what still needs real hardware and a human.

---

## What NEXORIS OS is (and isn't)

It's a **distribution**, built on Debian 13 — the same category as Kali or Parrot. It is **not**
a new operating system: the Linux kernel, systemd, APT, GRUB, the signed Secure Boot shim, KDE
Plasma and the security tools themselves all come straight from Debian. Writing a genuinely new
OS would take years and would throw away Debian's security updates and package signing — the
wrong trade for a security distro.

What the project *adds* on top of Debian:

- **NEXORIS Control Center** — a PySide6 desktop app: live system dashboard, a Security Tool
  Manager, and Pentest / Red Team / DFIR / OSINT workspaces (scope-enforced scans, findings with
  CVSS, evidence and chain of custody, an offline MITRE ATT&CK browser, PDF reports).
- A **privileged helper** with a polkit policy — the single audited entry point for root actions,
  validated against a root-owned allow-list. The GUI never runs shell strings.
- A **security baseline** — nftables default-deny firewall, AppArmor, auditd, AIDE integrity
  monitoring, a Lynis profile, tested LUKS full-disk encryption, hardened SSH defaults.
- An **isolated lab** — Juice Shop, DVWA, WebGoat and a Samba Active Directory training domain on
  a no-route-out Podman network, plus a Metasploitable VM, with snapshots and reset.
- The **build and release machinery** — live-build ISO profiles, a VM/OVA export pipeline, a
  signed APT repository builder, and signed `SHA256SUMS`.

Three editions are built from one tree; they differ only in which tools are preinstalled (Core 17,
Offensive 38, Professional 42, out of an 82-tool catalog).

---

## How the work was organised: milestones, not vibes

The single biggest factor in getting something real was refusing to "generate the whole OS." The
work went in seven milestones, each ending in a build, a test run, and an honest report:

1. **Architecture** — package selection, tool compatibility matrix, GUI structure, DB schema, risks.
2. **Debian foundation** — live-build tree; ISO boots to Plasma under BIOS and UEFI; Calamares installs.
3. **Visual identity** — Plymouth splash, SDDM login, icons, a NEXORIS welcome app replacing KDE's.
4. **Control Center** — dashboard, tool manager, the four workspaces, PDF reporting.
5. **Toolkit** — modular installers with checksum/signature verification; update tracking.
6. **Isolated lab** — the container/VM lab, proven isolated with firewall counters.
7. **Hardening + distribution** — AppArmor/AIDE/Lynis/LUKS, then the signed repo, signed checksums,
   Professional ISO and release docs.

Each milestone had explicit **exit criteria** ("ISO boots to Plasma in QEMU BIOS and OVMF;
Calamares installs to disk"). A milestone wasn't "done" because the code looked right — it was done
when a command proved it.

---

## The rule that made it trustworthy

One rule shaped everything: **never claim functionality without testing, and never report a test as
passed unless it actually ran.** The dashboard measures the real system or shows "Unknown" and why —
it never simulates. Every number in the build report comes from a command whose output was captured.

This sounds obvious. It is not how most AI-generated projects behave; the default failure mode is a
confident "✅ it works" over code that was never executed. Holding the line here is what separates a
demo from something you could hand to a skeptic.

---

## The best part: the bugs it caught (and that caught it)

A build report full of green checks is boring and a little suspicious. The real story is in the
failures — because each one was found by a test that ran, and fixed, and re-tested.

- **The installed system wouldn't have booted once imported as a VM.** The EFI *fallback* boot file
  was the wrong loader. A boot with an empty firmware boot list exposed it; a new installer step
  fixed it. Then a later Debian update **moved the Calamares mount path** (`/tmp/calamares-root-…` →
  `/tmp/user/0/calamares-root-…`) and broke the fix again — now matched wherever it mounts, with a
  regression test.

- **A hardening dependency phoned home and broke the build.** `apt-listbugs`, adopted from a Lynis
  suggestion, installs an APT hook that queries Debian's bug tracker over the network on *every* apt
  run. On a security distro that's unwanted egress, and it broke offline/sandboxed builds. Removed.

- **Secure Boot status read "Unknown"** on a system where it was actually enforcing — a wrong
  identifier in the detection code. The final image reports "Enabled."

- **PDF reports failed text search.** "fi" was stored as a single ligature character, so searching a
  report for "file" found nothing. Fixed in the PDF text layer.

- **The AD training domain crashed under rootless Podman** — its user-ID range fell outside the
  mapped IDs. Moved the range; the domain controller then served LDAP to the attack box while egress
  stayed blocked.

- **Two catalog tools no longer build on Debian 13** (theHarvester, feroxbuster), and one (`httpx`)
  collided with an unrelated Debian program of the same name. Caught by an install/remove harness.

- **Meta-honesty:** while writing the README I discovered my *own* earlier tool counts were wrong —
  a generated list's comment line had been counted, and tools conflated with packages. Corrected to
  the measured 17/38/42 across every document in one commit.

- **"Works on my machine," caught twice by a machine that had never seen the project.** Wiring up a
  GitHub Actions workflow to build the ISOs on a *pristine* runner was the real test of
  reproducibility — and the first run died in two places every local build had sailed through.
  First, `debootstrap` couldn't fetch Debian's `Release` file: the clean container had no `wget`,
  which debootstrap shells out to, and every machine I'd built on already had it. Then the live
  initrd came out **without the NEXORIS boot splash** — and that one took *seven* CI rounds to pin
  down, because it reproduced *only* in the clean container. The build log eventually proved it:
  the theme was in the initrd right after my hook rebuilt it (theme=1), then gone after live-build's
  own `update-initramfs -k all -t -u` takeover rebuild (theme=0). A chroot hook, a skip marker, even
  a second no-`-t` rebuild all failed — in that container, *no* `update-initramfs` run would
  re-include the theme once the takeover had run. The fix was to stop fighting it: a script that
  splices the theme files straight into the initrd's cpio (splitting the microcode and compressed
  segments, repacking with the original compression), independent of `update-initramfs` and its
  hooks — covered by its own round-trip tests over gzip/zstd/xz. The *last* failure after that was
  mundane: the ISO is built as root inside Docker, so the split-and-upload step, running as the
  unprivileged runner, hit "Permission denied" until a `chown` was added. All textbook environment
  bugs — and finding them is the entire reason to build on a machine that starts empty.

Under **QEMU without KVM** (10–30× slower), timing bit back too: the AIDE integrity database, which
hashes the whole install on first boot, didn't finish inside the test window. That's recorded as a
known timing artifact, not dressed up as a pass.

---

## Where the line fell: what AI could *not* do here

This is the honest ledger, and it's the most useful thing in the post:

- **No real hardware, ever.** Everything ran under QEMU/TCG emulation. Not once on a physical
  machine, real **VMware Workstation**, or **VirtualBox** — only structural checks of the OVA and
  QEMU boots.
- **The APT repository isn't hosted.** The builder and verifier work (including rejecting a tampered
  index), the keyring and source ship in the image — but the source ships **disabled**, and the
  signing key is a **development** key. A real release needs an offline production key and a host.
- **The ISOs reach the outside world through CI, not this session.** The coding session itself
  is sandboxed and *cannot* create GitHub releases or push tags; a GitHub Actions workflow does that
  instead, building each ISO on a clean runner, splitting them past GitHub's 2 GiB asset limit, and
  publishing a checksummed prerelease — now live as **`v1.0`**, all three editions downloadable with
  a `SHA256SUMS` manifest. That pipeline is where the "clean machine" bugs above surfaced. It's a
  deliberate hand-off: the part that reaches the outside world runs under the user's own account, not
  the agent's — the agent could *author and drive* the pipeline, but not *be* the publisher.
- **Untested paths:** legacy-BIOS install, manual partitioning, USB persistence; a few upstream tools
  (nuclei, Volatility 3) never run on real data in the sandbox; Caldera only exercised via its
  read-only API.
- **Security hardening not fully proven:** AppArmor runs in *complain* mode (no AppArmor-enforcing
  kernel was available); the Lynis ≥70 target hasn't been measured on a booted install.

None of these are hidden. They live in a `KNOWN-ISSUES.md` with stable IDs, linked from the README.
The agent's job ended exactly where the emulator's reach did.

---

## What I'd tell someone trying this

1. **Build on a real foundation.** "Make a new OS" is a trap; "make a distribution on Debian" is
   achievable and keeps you inside a signed, maintained supply chain.
2. **Work in milestones with executable exit criteria.** The phrase "it's done when a command proves
   it" is worth more than any amount of planning prose.
3. **Make honesty a hard rule, in writing.** "Never claim what wasn't tested" has to be stated and
   enforced, or you get a beautiful report of things that never ran.
4. **Treat the agent's confidence as a hypothesis, not a result.** The value showed up when tests
   contradicted the code — including the agent's own mistakes.
5. **Know where the sandbox stops.** No KVM, no real hardware, no hosting. Plan for a human to pick
   up those steps; don't let the write-up imply they're done.

---

## Numbers

| | |
|---|---|
| Elapsed time | ~3 days |
| Commits / files | 48 / 297 |
| Python | ~17,300 lines |
| Automated tests | 318 (317 passed, 1 skipped) |
| Documentation | ~30,400 words |
| Tool catalog | 82 tools, 9 categories |
| Editions / ISOs | 3 (Core, Offensive, Professional) |
| Model & tooling | Claude Opus (configured Opus 5.5, served Opus 4.8) in Claude Code |
| Generated tokens / cost | ~957k output tokens · ~$135 — the session's own measured totals |
| Verified | builds, installs, Secure-Boot boots, LUKS, lab isolation, signed repo + checksums — **all under emulation** |

> *A note on the figures:* the token and cost numbers are the **session's own measured totals**, not
> estimates — ~957k tokens generated for ~$135, over ~3 days. The session also read ~247M tokens *from
> cache* (the working context re-read each turn) and wrote ~3.7M to it; those are large by nature and
> easy to misread, so the two figures worth quoting are **generated tokens** and **cost**. Nothing here
> is a guess — which is the one rule the project is built on.

---

## Is it production-ready?

**No — and that's stated plainly everywhere.** It's an early, dependent distribution: no hosted
update repository yet, and no real-hardware validation. What it *is*: a complete, reproducible,
independently branded Debian derivative whose every claim is backed by a test you can re-run from
the repo. The remaining work before a 1.0 is mostly the part the emulator can't do — real hardware,
real hypervisors, and hosting the signed archive.

That, honestly, is the most interesting finding of all: an AI pair can carry a project like this
remarkably far — right up to the edge of the physical world, and no further.

---

## Beyond NEXORIS: the reusable part, and where it could go

The most valuable output here isn't "a security distro." It's the **method and the machinery** behind
it: a Debian base, a reproducible build, a test suite, a signed-release pipeline, and — above all — a
modular desktop framework (a PySide6 control plane plus a single audited privileged helper) that can
be re-targeted. That skeleton makes *sector-specific* distributions achievable. A few honest
perspectives:

- **Sovereignty.** The strongest case. An organization — or a country — can own the whole chain: a
  sovereign, mirrored APT repository with packages signed by an **offline national/organizational
  key**, reproducible builds that let you *prove* what runs on a fleet, and no dependence on a foreign
  vendor for critical updates. The value is supply-chain independence. The hard part is hosting and
  maintaining that repository for years and tracking Debian's CVEs — a standing team, not a one-off.

- **Security, beyond the offensive angle.** The same base yields a **hardened enterprise desktop**
  (AppArmor in *enforce*, nftables, auditd, AIDE, enforced LUKS, hardened SSH — most of it already
  here, minus the offensive tools, aimed at a CIS / national-agency benchmark) or a **locked-down
  appliance / kiosk** (minimal, read-only, single-purpose: a SOC or forensic station). The hard part
  is taking the hardening from "tested under emulation" to "proven in *enforce* on real hardware,"
  ideally against a published benchmark.

- **Education.** Low barrier, high impact. The isolated lab (Juice Shop, DVWA, WebGoat, a training AD
  domain) plus the Learning Center and guided exercises are already most of a **cyber-training**
  product; a **classroom/lab** edition (curated app set, fleet management, easy reset) is a short step.
  The value is educational sovereignty with no licence cost. The hard part is ergonomics for
  non-technical users and sustained support for teachers rather than admins.

- **Health — with caution.** A hardened clinical workstation (traceability, encryption, network
  segmentation) is technically within reach. But healthcare demands **regulatory compliance** —
  health-data protection, device certification, clinical validation — that engineering alone does not
  deliver. The honest line: you can build a solid technical base; you **cannot** self-declare it
  "health-compliant." That needs audits, lawyers and certification, and must not be promised lightly.

The common thread is the honest one: **the ISO is never the problem** — we can produce one in days.
The real cost, and the real line between a project and a product, is **maintenance** (tracking CVEs,
shipping fixes), a **hosted signed repository** with serious key management, **real-hardware and user
support**, and — for health or government — **compliance and certification**. That is exactly the line
where NEXORIS stops today. So yes, sector distributions are entirely feasible; what decides success is
the commitment to *maintain* them, not the ability to *generate* them.

A sensible path isn't to chase all four at once. It's to capitalize the base into a reusable
**build framework** (package profiles + parameterizable branding + a modular control plane + the
signed pipeline), then prove **one** vertical end-to-end — the most realistic being cyber-education or
a sovereign hardened desktop for a specific organization. One vertical carried through to real
hardware and a hosted repository is worth more than four stuck at the emulator.

---

*NEXORIS OS — Master the Cyber Domain. The full source, build scripts, test suite, build report and
known-issues list are in the repository; nothing in this article is extrapolated beyond what those
record.*
