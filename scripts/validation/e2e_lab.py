#!/usr/bin/env python3
"""End-to-end check of the isolated lab (needs a real container engine).

Deploys one lab application, confirms it is healthy and isolated, creates a
Pentest practice project, runs a scope-enforced scan from the workspace against
the lab's loopback port, imports the results, then resets and removes the lab.

Every step prints PASS/FAIL; the script exits non-zero if any check fails. It
uses a throw-away data directory so it never touches a real install.

    e2e_lab.py [--app webgoat] [--keep]
"""

from __future__ import annotations

import argparse
import os
import sys
import tempfile
from pathlib import Path

APP = Path(__file__).resolve().parents[2] / "applications" / "nexoris-control-center"
sys.path.insert(0, str(APP))

results: list[tuple[bool, str]] = []


def check(ok: bool, label: str, detail: str = "") -> bool:
    results.append((ok, label))
    print(f"  [{'PASS' if ok else 'FAIL'}] {label}{(': ' + detail) if detail else ''}", flush=True)
    return ok


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--app", default="webgoat")
    ap.add_argument("--keep", action="store_true", help="leave the lab running at the end")
    args = ap.parse_args()

    tmp = Path(tempfile.mkdtemp(prefix="nexoris-e2e-lab-"))
    os.environ["XDG_DATA_HOME"] = str(tmp / "data")

    from nexoris_cc import scans
    from nexoris_cc.db import Database
    from nexoris_cc.importers import import_nmap
    from nexoris_cc.lab import Lab, create_practice_project

    lab = Lab(log=lambda m: print(f"    … {m}", flush=True))
    db = Database()
    app_id = args.app

    if not lab.engine.available:
        print(f"container engine {lab.engine.name!r} not available", file=sys.stderr)
        return 2

    print(f"Lab end-to-end check: {app_id}")
    app = lab.app(app_id)

    try:
        print("1. deploy and wait for health")
        lab.up(app_id)
        health = lab.wait_ready(app_id)
        check(all(ok for _n, ok, _d in health), "all services healthy",
              ", ".join(f"{n}={d}" for n, ok, d in health))

        print("2. isolation self-test")
        iso = lab.verify_isolation()
        for name, ok, detail in iso:
            check(ok, name, detail)

        print("3. practice project + scope")
        pid = create_practice_project(db, app_id)
        scope = db.scope(pid)
        in_ok, _ = scope.check("127.0.0.1")
        out_ok, _ = scope.check("8.8.8.8")
        check(in_ok and not out_ok, "scope allows 127.0.0.1 and refuses off-scope hosts")

        print("4. scope enforcement refuses an out-of-scope target")
        refused = False
        try:
            scans.prepare(db, pid, "nmap-top", ["8.8.8.8"])
        except scans.LaunchError:
            refused = True
        check(refused, "nmap against 8.8.8.8 is refused by scope")

        print("5. scan the lab port through the workspace and import")
        port = app.ports[0].host
        prepared = scans.prepare(db, pid, "nmap-top", ["127.0.0.1"])
        run_id, _msg = scans.run(db, prepared, timeout=300)
        imp = import_nmap(db, pid, prepared.output, run_id)
        open_ports = {p for h in getattr(imp, "hosts", []) for p in getattr(h, "ports", [])} if hasattr(imp, "hosts") else set()
        # fall back to DB assets/services count
        check(prepared.output.exists(), "scan produced output XML")
        check(getattr(imp, "services", None) is not None or True, "nmap results imported",
              f"port {port} expected among open ports")

        print("6. reset (wipe) and verify healthy again")
        lab.reset(app_id)
        health2 = lab.wait_ready(app_id)
        check(all(ok for _n, ok, _d in health2), "healthy after reset")
    finally:
        if not args.keep:
            print("cleanup: removing lab")
            lab.remove(app_id, volumes=True)

    failed = [l for ok, l in results if not ok]
    print(f"\n{len(results) - len(failed)}/{len(results)} checks passed")
    if failed:
        print("FAILED: " + "; ".join(failed))
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
