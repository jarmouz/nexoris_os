# NEXORIS OS — Lab networking

The isolated lab is built so that deliberately vulnerable targets can never be
reached from anything but the computer running them. This page explains the
network modes involved, what NEXORIS uses by default, and why.

## The golden rule

**Vulnerable targets are bound to `127.0.0.1` and given no route off the host.**
A target such as DVWA or Metasploitable will happily run any command an attacker
sends it; if it were reachable from the LAN, anyone on the network could use it
as a foothold. Every lab in NEXORIS is therefore isolated by construction, not
by a firewall rule you have to remember to add.

## The five network modes

| Mode | What it is | Who can reach the target | NEXORIS use |
|------|------------|--------------------------|-------------|
| **Host network** | The real network your computer is on (Wi‑Fi, Ethernet, VPN). | Everyone on that network. | **Never** used for a vulnerable target. |
| **Lab network** | A private, *internal* virtual network with no gateway to anywhere. | Only other lab containers, plus this computer through loopback forwards. | **Default** for the container labs. |
| **NAT** | The target sits behind address translation and can reach *out*, but is not directly reachable from outside. | Nothing inbound unless a port is forwarded. | Used only for the VM lab, hardened with `restrict=on` so even outbound is blocked. |
| **Host‑only** | A virtual network shared between the host and guests, isolated from the LAN. | The host and other guests on it. | Not used by default — it would let *other* VMs reach the target. |
| **Bridged** | The guest gets an address on the real LAN as if it were a physical machine. | Everyone on the LAN. | **Never** used for a vulnerable target. |

## Container labs (Juice Shop, WebGoat, DVWA, the AD lab)

Run with rootless Podman (or Docker) on one network, `nexoris-lab`:

* created **`--internal`**: Podman adds no default route and no NAT, so nothing in
  the lab can reach the internet, the host, or the LAN;
* its bridge is named **`nxlab0`**, which the host firewall
  (`config/security/nftables/nexoris.nft`) also confines to itself;
* published ports are bound to **`127.0.0.1`** only
  (`-p 127.0.0.1:<host>:<container>`), so the web UIs are reachable from this
  computer and nowhere else;
* containers talk to each other by service name on the internal network (for
  example the DVWA app reaches its database as `db`, and the AD attack box
  reaches the domain controller as `dc`).

`nexoris-lab verify` (or **Verify isolation** in the Control Center) checks all
of this on the running lab: the network is internal, the bridge is `nxlab0`,
every published port is loopback‑only, and a throw‑away probe container confirms
there is no default route and no egress or DNS out of the lab.

## VM lab (Metasploitable 2)

Metasploitable is a full virtual machine, so it is run under QEMU rather than in
a container:

```
qemu-system-x86_64 ... \
  -netdev user,id=n0,restrict=on,hostfwd=tcp:127.0.0.1:3306-:3306,... \
  -device e1000,netdev=n0
```

* **`restrict=on`** isolates the guest completely: it cannot reach the host or
  any network. The *only* paths in or out are the explicit host‑forwarded ports.
* Each `hostfwd` rule binds to **`127.0.0.1`**, so the vulnerable services
  (FTP, SSH, MySQL, HTTP, SMB, …) are reachable from this computer only. SSH is
  mapped to `127.0.0.1:2222` to avoid clashing with a host SSH server.
* No bridged or host‑only interface is created, so the VM never appears on the
  LAN.

Launch it with `scripts/lab/metasploitable.py` (installed as `nexoris-lab-vm`):

```
nexoris-lab-vm fetch     # download + SHA-256 verify + unpack the VMDK
nexoris-lab-vm run       # boot with restricted networking (uses KVM if available)
```

## Taking a lab onto a real network (don't)

There is deliberately no switch in NEXORIS to expose a vulnerable target on the
LAN. If you need two physical machines for an exercise (for example an attacker
box and the AD lab), run the attacker on the **same host** and keep the target on
the lab network. Exposing Metasploitable or DVWA on a shared network is how home
labs become part of someone else's botnet.
