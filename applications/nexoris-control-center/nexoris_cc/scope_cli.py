"""nexoris-scope — check targets against a project's authorised scope from the terminal.

    nexoris-scope list
    nexoris-scope check TARGET [TARGET...]        (project from --project or $NEXORIS_PROJECT)
    nexoris-scope filter < targets.txt            (prints only in-scope targets; reasons on stderr)

Exit status of 'check': 0 if every target is in scope, 3 if any is not.
"""

from __future__ import annotations

import argparse
import os
import sys

from nexoris_cc.db import Database


def _resolve(db: Database, ref: str | None) -> int:
    ref = ref or os.environ.get("NEXORIS_PROJECT")
    if not ref:
        raise SystemExit("no project: pass --project NAME|ID or set NEXORIS_PROJECT")
    for row in db.projects():
        if str(row["id"]) == ref or row["name"] == ref or row["uuid"] == ref:
            return row["id"]
    raise SystemExit(f"project not found: {ref}")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="nexoris-scope", description="Check targets against an authorised scope.")
    ap.add_argument("--project", "-p")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("list", help="list projects")
    chk = sub.add_parser("check", help="check one or more targets")
    chk.add_argument("targets", nargs="+")
    sub.add_parser("filter", help="read targets on stdin, print the in-scope ones")
    args = ap.parse_args(argv)

    db = Database()
    try:
        if args.cmd == "list":
            for row in db.projects():
                n = len(db.scope_rows(row["id"]))
                print(f"{row['id']:>4}  {row['kind']:<8} {row['status']:<10} {n:>3} scope entries  {row['name']}")
            return 0
        pid = _resolve(db, args.project)
        scope = db.scope(pid)
        if args.cmd == "check":
            all_ok = True
            for target in args.targets:
                ok, reason = scope.check(target)
                all_ok &= ok
                print(f"{'IN ' if ok else 'OUT'}  {target}  ({reason})")
            db.log("scope.check", ",".join(args.targets)[:200], outcome="ok" if all_ok else "out_of_scope",
                   project_id=pid)
            return 0 if all_ok else 3
        for line in sys.stdin:
            target = line.strip()
            if not target or target.startswith("#"):
                continue
            ok, reason = scope.check(target)
            if ok:
                print(target)
            else:
                print(f"dropped {target}: {reason}", file=sys.stderr)
        return 0
    finally:
        db.close()


if __name__ == "__main__":
    raise SystemExit(main())
