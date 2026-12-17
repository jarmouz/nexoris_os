#!/usr/bin/env python3
"""Render the NEXORIS SDDM theme outside SDDM, with stand-ins for SDDM's context objects.

Loads Main.qml in a QQuickView (offscreen), reports QML errors, can simulate a
failed login, and saves a screenshot. Used by tests/build/test_sddm_theme.py;
the real greeter is tested in a VM.

    render_sddm_theme.py THEME_DIR OUT.png [--fail-login] [--size 1280x800]
"""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
os.environ.setdefault("QT_QUICK_BACKEND", "software")

from PySide6.QtCore import QAbstractListModel, QModelIndex, QObject, Property, QSize, Qt, QTimer, QUrl, Signal, Slot
from PySide6.QtGui import QGuiApplication
from PySide6.QtQuick import QQuickView


class Sddm(QObject):
    loginFailed = Signal()
    loginSucceeded = Signal()

    def __init__(self):
        super().__init__()
        self.attempts: list[tuple[str, str, int]] = []

    @Property(str, constant=True)
    def hostName(self):
        return "nexoris"

    @Property(bool, constant=True)
    def canReboot(self):
        return True

    @Property(bool, constant=True)
    def canPowerOff(self):
        return True

    @Slot(str, str, int)
    def login(self, user, password, session):
        self.attempts.append((user, password, session))
        QTimer.singleShot(50, self.loginFailed.emit)

    @Slot()
    def reboot(self):
        pass

    @Slot()
    def powerOff(self):
        pass


class Keyboard(QObject):
    @Property(bool, constant=True)
    def capsLock(self):
        return False


class Sessions(QAbstractListModel):
    NameRole = Qt.UserRole + 4

    def __init__(self):
        super().__init__()
        self.names = ["Plasma (X11)", "Plasma (Wayland)"]

    def rowCount(self, parent=QModelIndex()):
        return len(self.names)

    def data(self, index, role):
        return self.names[index.row()] if role in (self.NameRole, Qt.DisplayRole) else None

    def roleNames(self):
        return {self.NameRole: b"name"}

    @Property(int, constant=True)
    def lastIndex(self):
        return 0


class Users(QObject):
    @Property(str, constant=True)
    def lastUser(self):
        return ""


def read_config(theme: Path) -> dict[str, str]:
    import configparser
    cp = configparser.ConfigParser(interpolation=None)
    cp.optionxform = str
    cp.read(theme / "theme.conf")
    return dict(cp["General"]) if "General" in cp else {}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("theme", type=Path)
    ap.add_argument("out", type=Path)
    ap.add_argument("--fail-login", action="store_true")
    ap.add_argument("--size", default="1280x800")
    ap.add_argument("--background", help="override the background image path")
    args = ap.parse_args()
    w, h = map(int, args.size.split("x"))

    app = QGuiApplication(sys.argv[:1])
    view = QQuickView()
    sddm, keyboard, sessions, users = Sddm(), Keyboard(), Sessions(), Users()
    config = read_config(args.theme)
    if args.background:
        config["background"] = args.background
    ctx = view.rootContext()
    for name, obj in (("sddm", sddm), ("keyboard", keyboard), ("sessionModel", sessions), ("userModel", users)):
        ctx.setContextProperty(name, obj)
    ctx.setContextProperty("config", config)
    errors: list[str] = []
    view.statusChanged.connect(lambda s: errors.extend(e.toString() for e in view.errors()))
    view.setResizeMode(QQuickView.SizeRootObjectToView)
    view.resize(QSize(w, h))
    view.setSource(QUrl.fromLocalFile(str(args.theme / "Main.qml")))
    if view.status() == QQuickView.Error or errors:
        print("\n".join(errors or [e.toString() for e in view.errors()]), file=sys.stderr)
        return 1
    view.show()
    root = view.rootObject()

    def act():
        if args.fail_login:
            root.findChild(QObject, "userField").setProperty("text", "analyst")
            root.findChild(QObject, "passwordField").setProperty("text", "wrong")
            from PySide6.QtCore import QMetaObject
            QMetaObject.invokeMethod(root, "doLogin")
        QTimer.singleShot(600, shoot)

    def shoot():
        view.grabWindow().save(str(args.out))
        if args.fail_login:
            msg = root.findChild(QObject, "message").property("text")
            print(f"attempts={sddm.attempts} message={msg!r}")
        app.quit()

    QTimer.singleShot(300, act)
    app.exec()
    # Destroy the QML scene before the Python stand-ins it binds to.
    view.setSource(QUrl())
    del view
    return 0


if __name__ == "__main__":
    sys.exit(main())
