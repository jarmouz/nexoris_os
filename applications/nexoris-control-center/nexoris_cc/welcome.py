"""NEXORIS Welcome: the first-login window (replaces KDE's Welcome Center).

Shows what this system is, the responsible-use terms, a live security check of
the running system (all values read from the system, nothing simulated) and
shortcuts to the next steps. It starts from /etc/xdg/autostart with
``--autostart`` and then only appears until the user unticks "Show at login".

Shortcuts start fixed programs (argv lists, no shell): the Control Center, the
installer in the live session, KDE's user-account settings and the Learning
Center.
"""

from __future__ import annotations

import argparse
import json
import shutil
import sys
from pathlib import Path

from nexoris_cc import paths, sysinfo

APP_ID = "org.nexoris.Welcome"
SETTINGS = "welcome.json"
LOGO = Path("/usr/share/nexoris/branding/nexoris-mark.svg")
_REPO_LOGO = Path(__file__).resolve().parents[3] / "config/branding/logo/nexoris-mark.svg"


def settings_path() -> Path:
    return paths.config_dir() / SETTINGS


def load_settings() -> dict:
    try:
        return json.loads(settings_path().read_text())
    except (OSError, ValueError):
        return {}


def save_settings(data: dict) -> None:
    settings_path().write_text(json.dumps(data, indent=2) + "\n")


def should_autostart() -> bool:
    return load_settings().get("show_at_login", True)


def actions(live: bool) -> list[tuple[str, str, list[str]]]:
    """(label, description, argv) for the shortcut buttons available on this system."""
    items = []
    if live and shutil.which("nexoris-install"):
        items.append(("Install NEXORIS OS", "Install to this computer's disk with the graphical installer.",
                      ["nexoris-install"]))
    items.append(("Open the Control Center", "Dashboard, Security Tool Manager and assessment workspaces.",
                  ["nexoris-control-center"]))
    if not live and shutil.which("kcmshell6"):
        items.append(("Change your password", "Account settings. Do this first on a VM image with a published password.",
                      ["kcmshell6", "kcm_users"]))
    items.append(("Learning Center", "Methodologies, ATT&CK, OWASP and tool documentation.",
                  ["nexoris-control-center", "--page", "learn"]))
    return items


def system_checks() -> list[tuple[str, sysinfo.Status]]:
    return [
        ("Firewall", sysinfo.firewall_status()),
        ("AppArmor", sysinfo.apparmor_status()),
        ("Secure Boot", sysinfo.secure_boot_status()),
        ("Updates", sysinfo.pending_updates()),
    ]


def build_window(live: bool):
    from PySide6.QtCore import QProcess, Qt
    from PySide6.QtGui import QIcon, QPixmap
    from PySide6.QtWidgets import (
        QCheckBox, QFrame, QGridLayout, QHBoxLayout, QLabel, QPushButton, QVBoxLayout, QWidget,
    )

    from nexoris_cc.ui.theme import TOKENS
    from nexoris_cc.ui.widgets import run_async

    t = TOKENS
    win = QWidget()
    win.setObjectName("Page")
    win.setWindowTitle("Welcome to NEXORIS OS")
    logo = LOGO if LOGO.exists() else _REPO_LOGO
    win.setWindowIcon(QIcon(str(logo)))
    win.resize(900, 640)
    root = QVBoxLayout(win)
    root.setContentsMargins(36, 30, 36, 24)
    root.setSpacing(16)

    head = QHBoxLayout()
    mark = QLabel()
    mark.setPixmap(QIcon(str(logo)).pixmap(72, 72))
    head.addWidget(mark)
    titles = QVBoxLayout()
    title = QLabel("Welcome to NEXORIS OS")
    title.setStyleSheet(f"font-size: 22pt; font-weight: 700; color: {t['text']};")
    sub = QLabel(f"{sysinfo.os_pretty_name()}{' — live session' if live else ''} · Master the Cyber Domain.")
    sub.setStyleSheet(f"color: {t['muted']}; font-size: 11pt;")
    titles.addWidget(title)
    titles.addWidget(sub)
    head.addLayout(titles, 1)
    root.addLayout(head)

    def card(heading: str) -> tuple[QFrame, QVBoxLayout]:
        frame = QFrame()
        frame.setObjectName("Card")
        lay = QVBoxLayout(frame)
        lay.setContentsMargins(18, 14, 18, 14)
        h = QLabel(heading)
        h.setStyleSheet(f"font-weight: 700; color: {t['cyan']}; letter-spacing: 1px;")
        lay.addWidget(h)
        return frame, lay

    use, use_lay = card("RESPONSIBLE USE")
    text = QLabel(
        "NEXORIS OS includes tools that can disrupt or compromise systems. Use them only against systems you own "
        "or have written authorisation to test, within the agreed scope, or in the isolated lab. Offensive tools "
        "are not preinstalled: the Tool Manager installs them on request and records each installation.")
    text.setWordWrap(True)
    use_lay.addWidget(text)
    root.addWidget(use)

    row = QHBoxLayout()
    row.setSpacing(16)
    checks, checks_lay = card("THIS SYSTEM")
    grid = QGridLayout()
    grid.setHorizontalSpacing(14)
    checks_lay.addLayout(grid)
    status_labels = {}
    for i, name in enumerate(("Firewall", "AppArmor", "Secure Boot", "Updates")):
        grid.addWidget(QLabel(name), i, 0)
        value = QLabel("checking…")
        value.setObjectName(f"check-{name}")
        value.setWordWrap(True)
        grid.addWidget(value, i, 1)
        status_labels[name] = value
    checks_lay.addStretch(1)
    row.addWidget(checks, 1)

    steps, steps_lay = card("NEXT STEPS")
    win.buttons = []
    for label, desc, argv in actions(live):
        b = QPushButton(label)
        b.setObjectName("Primary" if not win.buttons else "")
        b.setToolTip(desc)
        b.clicked.connect(lambda _=False, argv=argv: QProcess.startDetached(argv[0], argv[1:]))
        steps_lay.addWidget(b)
        d = QLabel(desc)
        d.setWordWrap(True)
        d.setStyleSheet(f"color: {t['muted']}; font-size: 9pt; margin-bottom: 6px;")
        steps_lay.addWidget(d)
        win.buttons.append((b, argv))
    steps_lay.addStretch(1)
    row.addWidget(steps, 1)
    root.addLayout(row, 1)

    foot = QHBoxLayout()
    show = QCheckBox("Show this window at login")
    show.setChecked(should_autostart())

    def toggled(on: bool) -> None:
        data = load_settings()
        data["show_at_login"] = on
        save_settings(data)

    show.toggled.connect(toggled)
    foot.addWidget(show)
    foot.addStretch(1)
    close = QPushButton("Close")
    close.clicked.connect(win.close)
    foot.addWidget(close)
    root.addLayout(foot)
    win.show_box = show
    win.status_labels = status_labels

    colors = {True: t["ok"], False: t["warn"], None: t["muted"]}

    def show_checks(result):
        for name, st in result:
            lab = status_labels[name]
            lab.setText(f"<span style='color:{colors[st.ok]}; font-weight:600'>{st.label}</span>"
                        f"<br><span style='color:{t['muted']}'>{st.detail}</span>")
        win.checks_done = True

    win.checks_done = False
    run_async(system_checks, show_checks)
    return win


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="nexoris-welcome", description="NEXORIS OS welcome window")
    ap.add_argument("--autostart", action="store_true", help="started at login: do nothing if the user turned it off")
    args, qt_args = ap.parse_known_args(argv if argv is not None else sys.argv[1:])
    if args.autostart and not should_autostart():
        return 0

    from PySide6.QtWidgets import QApplication

    from nexoris_cc.ui.theme import stylesheet

    app = QApplication([sys.argv[0], *qt_args])
    app.setApplicationName("NEXORIS Welcome")
    app.setDesktopFileName(APP_ID)
    app.setStyle("Fusion")
    app.setStyleSheet(stylesheet())
    win = build_window(sysinfo.is_live_session())
    win.show()
    code = app.exec()
    from PySide6.QtCore import QThreadPool
    QThreadPool.globalInstance().waitForDone(10_000)
    return code


if __name__ == "__main__":
    raise SystemExit(main())
