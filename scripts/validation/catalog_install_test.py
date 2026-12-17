#!/usr/bin/env python3
"""Install and remove every catalog tool on a fresh Debian 13 system, the way the Control Center does.

Host side (root): builds a minimal Debian 13 chroot with debootstrap, installs
the NEXORIS packages built from this checkout, creates an unprivileged user,
then runs this same script inside the chroot.

Inside the chroot, for every tool:
  * apt tools: ``nexoris-helper apt-install`` / ``apt-remove`` exactly as the
    Control Center calls it (directly as root: there is no polkit agent in a
    chroot, so pkexec is the one step not exercised);
  * per-user tools (pipx, go, cargo, git, release, container): the argv from
    ``nexoris_cc.actions.build_command`` run as the unprivileged user;
  * after install, ``nexoris_cc.toolstatus.detect`` must report the tool
    installed and its binaries must be present; after removal it must not.
    Where the Control Center has no automated removal (go, git), the documented
    manual step is performed and recorded as such.
Results go to a JSON file and a Markdown table.

    sudo catalog_install_test.py --debs build/dist/debs --work /var/tmp/nx-cat --out results/ [--only ID,...]
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

USER = "tester"
MIRROR = "https://deb.debian.org/debian"
BASE_PACKAGES = ["ca-certificates", "python3", "python3-yaml", "python3-jsonschema", "python3-psutil",
                 "pipx", "golang-go", "cargo", "git", "podman", "minisign", "sudo", "procps", "curl"]
# Network/proxy settings passed into the chroot (test infrastructure only).
PASS_ENV = ("https_proxy", "HTTPS_PROXY", "http_proxy", "HTTP_PROXY", "no_proxy", "NO_PROXY")


# ----------------------------------------------------------------------------- host side

def sh(*argv, check=True, **kw):
    print("+", " ".join(map(str, argv)), flush=True)
    return subprocess.run([str(a) for a in argv], check=check, **kw)


def mounted(path: Path) -> bool:
    return subprocess.run(["mountpoint", "-q", str(path)]).returncode == 0


def prepare_chroot(work: Path, debs: Path, ca: Path | None) -> Path:
    root = work / "chroot"
    if not (root / "usr/bin/apt-get").exists():
        root.mkdir(parents=True, exist_ok=True)
        sh("debootstrap", "--variant=minbase", "trixie", root, MIRROR)
    for sub, kind in (("proc", "proc"), ("sys", "sysfs"), ("dev", None), ("dev/pts", None)):
        target = root / sub
        if not mounted(target):
            if kind:
                sh("mount", "-t", kind, kind, target)
            else:
                sh("mount", "--bind", f"/{sub}", target)
    shutil.copy("/etc/resolv.conf", root / "etc/resolv.conf")
    if ca:
        dest = root / "usr/local/share/ca-certificates/nexoris-test-proxy.crt"
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy(ca, dest)
        proxy = os.environ.get("https_proxy") or os.environ.get("HTTPS_PROXY")
        conf = root / "etc/apt/apt.conf.d/99nexoris-test-proxy"
        conf.write_text((f'Acquire::https::Proxy "{proxy}";\n' if proxy else "") +
                        f'Acquire::https::CAInfo "/usr/local/share/ca-certificates/nexoris-test-proxy.crt";\n')
    (root / "etc/apt/sources.list").write_text(f"deb {MIRROR} trixie main\ndeb {MIRROR} trixie-updates main\n"
                                                f"deb https://security.debian.org/debian-security trixie-security main\n")
    env = dict(os.environ, DEBIAN_FRONTEND="noninteractive")
    sh("chroot", root, "apt-get", "update", env=env)
    sh("chroot", root, "apt-get", "install", "-y", "--no-install-recommends", *BASE_PACKAGES, env=env)
    if ca:
        sh("chroot", root, "update-ca-certificates", env=env)
    pkgs = sorted(p.name for p in debs.glob("nexoris-control-center_*.deb"))
    if not pkgs:
        sys.exit(f"no nexoris-control-center .deb in {debs}")
    staging = root / "tmp/debs"
    staging.mkdir(exist_ok=True)
    for name in pkgs:
        shutil.copy(debs / name, staging / name)
    # apt resolves the package's dependencies (PySide6, polkit, ...).
    sh("chroot", root, "apt-get", "install", "-y", "--reinstall", "--no-install-recommends",
       *[f"/tmp/debs/{n}" for n in pkgs], env=env)
    if subprocess.run(["chroot", root, "id", USER], capture_output=True).returncode != 0:
        sh("chroot", root, "useradd", "-m", "-s", "/bin/bash", USER)
    shutil.copy(__file__, root / "tmp/catalog_install_test.py")
    return root


def teardown(root: Path) -> None:
    for sub in ("dev/pts", "dev", "sys", "proc"):
        if mounted(root / sub):
            sh("umount", "-l", root / sub, check=False)


def write_report(results: list[dict], out: Path) -> None:
    out.mkdir(parents=True, exist_ok=True)
    (out / "catalog-install-results.json").write_text(json.dumps(results, indent=2) + "\n")
    lines = ["| Tool | Method | Install | Detected (version) | Remove | Gone after remove | Time | Notes |",
             "|---|---|---|---|---|---|---|---|"]
    for r in results:
        lines.append(f"| {r['id']} | {r['method']} | {r['install']} | {r.get('detected', '')} | {r.get('remove', '')} "
                     f"| {r.get('gone', '')} | {r.get('seconds', 0):.0f} s | {r.get('note', '').replace('|', '/')} |")
    counts: dict[str, int] = {}
    for r in results:
        counts[r["verdict"]] = counts.get(r["verdict"], 0) + 1
    summary = ", ".join(f"{v}: {n}" for v, n in sorted(counts.items()))
    (out / "catalog-install-results.md").write_text(f"Summary — {summary}\n\n" + "\n".join(lines) + "\n")
    print(f"\nSummary — {summary}")


def host_main(args) -> int:
    if os.geteuid() != 0:
        sys.exit("run as root (debootstrap, chroot)")
    root = prepare_chroot(args.work, args.debs, args.ca)
    results: list[dict] = []
    env = {k: v for k, v in os.environ.items() if k in PASS_ENV}
    env.update(PATH="/usr/sbin:/usr/bin:/sbin:/bin", LANG="C.UTF-8")
    try:
        cmd = ["chroot", str(root), "env", *[f"{k}={v}" for k, v in env.items()],
               "python3", "/tmp/catalog_install_test.py", "--inside", "--out", "/tmp/results.json"]
        if args.only:
            cmd += ["--only", args.only]
        print("+", " ".join(cmd[:3]), "... --inside", flush=True)
        subprocess.run(cmd, check=False)
        results = json.loads((root / "tmp/results.json").read_text())
    finally:
        teardown(root)
    write_report(results, args.out)
    return 0


# ----------------------------------------------------------------------------- inside the chroot

def user_env() -> dict[str, str]:
    home = f"/home/{USER}"
    env = {k: v for k, v in os.environ.items() if k in PASS_ENV}
    ca = "/etc/ssl/certs/ca-certificates.crt"
    env.update(HOME=home, USER=USER, LOGNAME=USER, LANG="C.UTF-8",
               PATH=f"{home}/.local/bin:{home}/go/bin:{home}/.cargo/bin:/usr/local/bin:/usr/bin:/bin",
               SSL_CERT_FILE=ca, REQUESTS_CA_BUNDLE=ca, PIP_CERT=ca, GIT_SSL_CAINFO=ca, CARGO_HTTP_CAINFO=ca,
               XDG_DATA_HOME=f"{home}/.local/share", XDG_CONFIG_HOME=f"{home}/.config")
    return env


def as_user(argv: list[str], extra_env: dict[str, str] | None = None, timeout: int = 3600):
    env = user_env()
    env.update(extra_env or {})
    cmd = ["runuser", "-u", USER, "--", "env", "-i", *[f"{k}={v}" for k, v in env.items()], *argv]
    return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, cwd="/tmp")


def detect_as_user(tool_id: str) -> dict:
    code = ("import json,sys; from nexoris_cc.catalog import load_catalog; from nexoris_cc.toolstatus import detect;"
            f"t=load_catalog().get({tool_id!r}); s=detect(t); print(json.dumps(s.__dict__))")
    proc = as_user(["python3", "-c", code], timeout=120)
    try:
        return json.loads(proc.stdout.strip().splitlines()[-1])
    except (IndexError, ValueError):
        return {"installed": False, "version": "", "detail": f"detect failed: {proc.stderr[-300:]}"}


def user_command(tool_id: str, operation: str) -> dict:
    """build_command evaluated as the user (paths such as ~/.local/share depend on who runs it)."""
    code = ("import json; from nexoris_cc.catalog import load_catalog; "
            "from nexoris_cc.actions import ActionUnavailable, build_command\n"
            f"t=load_catalog().get({tool_id!r})\n"
            f"try:\n c=build_command(t, {operation!r}); print(json.dumps({{'argv': list(c.argv), "
            "'privileged': c.privileged, 'env': dict(c.env)}))\n"
            "except ActionUnavailable as e: print(json.dumps({'unavailable': str(e)}))")
    proc = as_user(["python3", "-c", code], timeout=120)
    return json.loads(proc.stdout.strip().splitlines()[-1])


def tail(text: str, n: int = 400) -> str:
    text = " ".join(text.split())
    return text[-n:]


def run_tool(tool) -> dict:
    r = {"id": tool.id, "method": tool.method, "tier": tool.tier, "install": "", "verdict": ""}
    start = time.time()
    cmd = user_command(tool.id, "install")
    if "unavailable" in cmd:
        r.update(install="manual", verdict="manual", note=tail(cmd["unavailable"], 200))
        return r

    def execute(c: dict, timeout: int):
        if c["privileged"]:  # drop pkexec: run the helper directly as root
            return subprocess.run(c["argv"][1:], capture_output=True, text=True, timeout=timeout,
                                  env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin",
                                       **{k: v for k, v in os.environ.items() if k in PASS_ENV}})
        return as_user(c["argv"], c["env"], timeout=timeout)

    proc = execute(cmd, 3600)
    r["install"] = f"exit {proc.returncode}"
    status = detect_as_user(tool.id)
    r["detected"] = f"{'yes' if status['installed'] else 'no'} ({status.get('version') or '-'})"
    if proc.returncode != 0 or not status["installed"]:
        r.update(verdict="install-failed", note=tail(proc.stdout + proc.stderr), seconds=time.time() - start)
        return r

    # Remove (or the documented manual step) and check it is gone.
    rm = user_command(tool.id, "remove")
    note = ""
    if "unavailable" in rm:
        # The Control Center tells the user what to delete; do exactly that.
        if tool.method == "go":
            targets = [f"/home/{USER}/go/bin/{b}" for b in tool.binaries]
        elif tool.method == "git":
            targets = [f"/home/{USER}/.local/share/nexoris/tools/{tool.id}"]
        else:
            targets = []
        rproc = as_user(["rm", "-rf", "--", *targets]) if targets else None
        r["remove"] = "manual step" if rproc is not None and rproc.returncode == 0 else "manual step failed"
        note = f"remove: {rm['unavailable']}"
    else:
        rproc = execute(rm, 1800)
        r["remove"] = f"exit {rproc.returncode}"
        if rproc.returncode != 0:
            note = tail(rproc.stdout + rproc.stderr)
    gone = not detect_as_user(tool.id)["installed"]
    r["gone"] = "yes" if gone else "no"
    removed_ok = r["remove"] in ("exit 0", "manual step")
    r["verdict"] = "pass" if gone and removed_ok else "remove-failed"
    if rproc is not None and rproc.returncode == 77 and "protected packages" in (rproc.stderr + rproc.stdout):
        # The helper refuses removals that would take protected system packages with them: by design.
        r["verdict"] = "kept (protected)"
    r["note"] = note
    r["seconds"] = time.time() - start
    return r


def inside_main(args) -> int:
    from nexoris_cc.catalog import load_catalog

    catalog = load_catalog()
    only = set(args.only.split(",")) if args.only else None
    results = []
    order = {"apt": 0, "pipx": 1, "go": 2, "cargo": 3, "git": 4, "release": 5, "container": 6, "vendor": 7}
    for tool in sorted(catalog, key=lambda t: (order.get(t.method, 9), t.id)):
        if only and tool.id not in only:
            continue
        print(f"== {tool.id} ({tool.method})", flush=True)
        try:
            r = run_tool(tool)
        except subprocess.TimeoutExpired as exc:
            r = {"id": tool.id, "method": tool.method, "tier": tool.tier, "install": "timeout",
                 "verdict": "install-failed", "note": str(exc)[:200]}
        print(f"   {r['verdict']}: install {r['install']} detected {r.get('detected', '')} remove {r.get('remove', '')}"
              f" {r.get('note', '')[:160]}", flush=True)
        results.append(r)
        Path(args.out).write_text(json.dumps(results, indent=2))
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--inside", action="store_true", help=argparse.SUPPRESS)
    ap.add_argument("--debs", type=Path, default=Path("build/dist/debs"))
    ap.add_argument("--work", type=Path, default=Path("/var/tmp/nexoris-catalog-test"))
    ap.add_argument("--out", default="build/dist/catalog-test")
    ap.add_argument("--ca", type=Path, help="extra CA certificate for a TLS-intercepting proxy (test machines only)")
    ap.add_argument("--only", help="comma-separated tool ids")
    args = ap.parse_args()
    if args.inside:
        return inside_main(args)
    args.out = Path(args.out)
    return host_main(args)


if __name__ == "__main__":
    sys.exit(main())
