"""Application entry point."""

from __future__ import annotations

import argparse
import sys

from nexoris_cc import APP_ID, APP_NAME, __version__


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="nexoris-control-center", description=APP_NAME)
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument("--page", default="dashboard", help="page to open (dashboard, tools, pentest, …)")
    parser.add_argument("--check-catalog", action="store_true", help="validate the tool catalog and exit")
    args, qt_args = parser.parse_known_args(argv if argv is not None else sys.argv[1:])

    from nexoris_cc.catalog import CatalogError, load_catalog

    try:
        catalog = load_catalog()
    except CatalogError as exc:
        print(f"catalog error: {exc}", file=sys.stderr)
        return 2
    if args.check_catalog:
        print(f"catalog OK: {len(catalog)} tools in {len(catalog.categories)} categories")
        return 0

    from PySide6.QtWidgets import QApplication

    from nexoris_cc.db import Database
    from nexoris_cc.ui.main_window import MainWindow
    from nexoris_cc.ui.theme import stylesheet

    app = QApplication([sys.argv[0], *qt_args])
    app.setApplicationName(APP_NAME)
    app.setDesktopFileName(APP_ID)
    app.setStyle("Fusion")
    app.setStyleSheet(stylesheet())

    db = Database()
    db.log("app.start", APP_NAME, version=__version__)
    window = MainWindow(catalog, db)
    window.show_page(args.page)
    window.show()
    code = app.exec()
    # Let in-flight background collections finish before Qt objects are torn down.
    from PySide6.QtCore import QThreadPool
    QThreadPool.globalInstance().waitForDone(10_000)
    db.close()
    return code


if __name__ == "__main__":
    raise SystemExit(main())
