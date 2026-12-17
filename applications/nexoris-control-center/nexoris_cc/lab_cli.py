"""nexoris-lab — deploy and control the isolated cybersecurity lab from the terminal.

    nexoris-lab list                    show every lab application and its state
    nexoris-lab status  APP             containers, images and health of one lab
    nexoris-lab up      APP [--yes]     pull/build images and start the lab
    nexoris-lab start   APP             start a stopped lab
    nexoris-lab stop    APP             stop the lab (keep data)
    nexoris-lab reset   APP [--yes]     wipe data and recreate from the pinned images
    nexoris-lab rm      APP [--keep-data]
    nexoris-lab urls    APP             print the loopback URLs the lab serves
    nexoris-lab shell   APP             open a shell in the lab's interactive container
    nexoris-lab verify                  check that the lab network is isolated
    nexoris-lab snapshot  APP NAME      save a named snapshot (images + data)
    nexoris-lab snapshots APP           list snapshots
    nexoris-lab restore   APP NAME [--yes]
    nexoris-lab rmsnapshot APP NAME

Every lab runs on an internal network with ports bound to 127.0.0.1 only. The
deliberately vulnerable applications are never exposed to any other network.
"""

from __future__ import annotations

import argparse
import os
import sys

from nexoris_cc.lab import Lab, LabError


def _fmt_checks(checks: list[tuple[str, bool, str]]) -> str:
    return "\n".join(f"  [{'ok ' if ok else 'FAIL'}] {name}: {detail}" for name, ok, detail in checks)


def _confirm(app, assume_yes: bool, action: str) -> bool:
    if assume_yes or not sys.stdin.isatty():
        return assume_yes
    print(f"{app.name} is a deliberately vulnerable training target.")
    if app.warning:
        print(app.warning)
    reply = input(f"Really {action}? Type the lab id ({app.id}) to continue: ").strip()
    return reply == app.id


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="nexoris-lab", description="Control the isolated cybersecurity lab.")
    ap.add_argument("--engine", choices=("podman", "docker"), help="override $NEXORIS_LAB_ENGINE")
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name in ("status", "up", "start", "stop", "reset", "urls", "shell"):
        sub.add_parser(name).add_argument("app")
    sub.add_parser("list")
    sub.add_parser("verify")
    # per-command extra flags
    sub.choices["up"].add_argument("--yes", "-y", action="store_true", help="skip the confirmation prompt")
    sub.choices["reset"].add_argument("--yes", "-y", action="store_true")
    rm = sub.add_parser("rm")
    rm.add_argument("app")
    rm.add_argument("--keep-data", action="store_true", help="keep the data volumes")
    snap = sub.add_parser("snapshot")
    snap.add_argument("app")
    snap.add_argument("name")
    sub.add_parser("snapshots").add_argument("app")
    res = sub.add_parser("restore")
    res.add_argument("app")
    res.add_argument("name")
    res.add_argument("--yes", "-y", action="store_true")
    rms = sub.add_parser("rmsnapshot")
    rms.add_argument("app")
    rms.add_argument("name")
    args = ap.parse_args(argv)

    if args.engine:
        os.environ["NEXORIS_LAB_ENGINE"] = args.engine
    lab = Lab(log=lambda m: print(f"… {m}", file=sys.stderr))

    try:
        if args.cmd == "list":
            for app in lab.apps.values():
                st = lab.status(app.id)
                print(f"{app.id:<12} {st.state:<8} {app.category:<17} {app.name}")
            return 0

        if args.cmd == "verify":
            checks = lab.verify_isolation()
            print(_fmt_checks(checks))
            return 0 if all(ok for _n, ok, _d in checks) else 3

        app = lab.app(args.app)

        if args.cmd == "status":
            st = lab.status(app.id)
            print(f"{app.name}: {st.state}")
            for cname, cstate in st.containers.items():
                print(f"  container {cname}: {cstate}")
            for ref, present in st.images_present.items():
                print(f"  image {ref}: {'present' if present else 'missing'}")
            if st.state == "running":
                print(_fmt_checks(lab.health(app.id)))
            return 0

        if args.cmd == "up":
            if not _confirm(app, args.yes, "deploy and start it"):
                print("cancelled", file=sys.stderr)
                return 1
            lab.up(app.id)
            checks = lab.wait_ready(app.id)
            print(_fmt_checks(checks))
            for name, url in app.urls:
                print(f"  {name}: {url}")
            return 0 if all(ok for _n, ok, _d in checks) else 3

        if args.cmd == "start":
            lab.start(app.id)
            print(_fmt_checks(lab.wait_ready(app.id)))
            return 0

        if args.cmd == "stop":
            lab.stop(app.id)
            print(f"{app.name}: stopped")
            return 0

        if args.cmd == "reset":
            if not _confirm(app, args.yes, "wipe its data and recreate it"):
                print("cancelled", file=sys.stderr)
                return 1
            lab.reset(app.id)
            print(_fmt_checks(lab.wait_ready(app.id)))
            return 0

        if args.cmd == "rm":
            lab.remove(app.id, volumes=not args.keep_data)
            print(f"{app.name}: removed" + ("" if args.keep_data else " (with data)"))
            return 0

        if args.cmd == "urls":
            for name, url in app.urls:
                print(f"{name}: {url}")
            return 0

        if args.cmd == "shell":
            if not app.shell:
                raise LabError(f"{app.name} has no interactive shell container")
            svc = next(s for s in app.services if s.name == app.shell)
            os.execvp(lab.engine.name,  # noqa: S606  (fixed argv, no shell)
                      [lab.engine.name, "exec", "-it", app.container(svc), "/bin/bash"])

        if args.cmd == "snapshot":
            m = lab.snapshot(app.id, args.name)
            print(f"snapshot {args.name!r} saved: {len(m['images'])} image(s), {len(m['volumes'])} volume(s)")
            return 0

        if args.cmd == "snapshots":
            snaps = lab.snapshots(app.id)
            if not snaps:
                print("(none)")
            for s in snaps:
                print(f"{s['name']:<20} {s.get('created', '?')}  {len(s.get('volumes', {}))} volume(s)")
            return 0

        if args.cmd == "restore":
            if not _confirm(app, args.yes, f"replace its current state with snapshot {args.name!r}"):
                print("cancelled", file=sys.stderr)
                return 1
            lab.restore(app.id, args.name)
            print(_fmt_checks(lab.wait_ready(app.id)))
            return 0

        if args.cmd == "rmsnapshot":
            lab.delete_snapshot(app.id, args.name)
            print(f"snapshot {args.name!r} deleted")
            return 0
    except LabError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
