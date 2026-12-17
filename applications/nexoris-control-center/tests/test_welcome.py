"""NEXORIS Welcome window and the system checks it shows."""

from __future__ import annotations

import time

import pytest

from nexoris_cc import sysinfo, welcome


def test_secure_boot_states(tmp_path):
    assert sysinfo.secure_boot_status(tmp_path).label == "Legacy BIOS"
    efivars = tmp_path / "firmware/efi/efivars"
    efivars.mkdir(parents=True)
    assert sysinfo.secure_boot_status(tmp_path).label == "Unknown"        # efivarfs empty: not mounted
    (efivars / "BootOrder-8be4df61-93ca-11d2-aa0d-00e098032b8c").write_bytes(b"\x07\x00\x00\x00\x00\x00")
    assert sysinfo.secure_boot_status(tmp_path).label == "Disabled"       # firmware without Secure Boot
    assert sysinfo.SECURE_BOOT_VAR == "SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c"  # EFI_GLOBAL_VARIABLE
    var = efivars / sysinfo.SECURE_BOOT_VAR
    var.write_bytes(b"\x06\x00\x00\x00\x01")
    assert sysinfo.secure_boot_status(tmp_path).ok is True
    var.write_bytes(b"\x06\x00\x00\x00\x00")
    assert sysinfo.secure_boot_status(tmp_path).label == "Disabled"


def test_live_session_detection(tmp_path):
    assert not sysinfo.is_live_session(tmp_path)
    (tmp_path / "live").mkdir()
    assert sysinfo.is_live_session(tmp_path)


def test_show_at_login_setting_persists(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
    assert welcome.should_autostart()
    welcome.save_settings({"show_at_login": False})
    assert not welcome.should_autostart()
    assert welcome.main(["--autostart"]) == 0      # returns without opening a window


def test_actions_depend_on_session(monkeypatch):
    monkeypatch.setattr(welcome.shutil, "which", lambda name: f"/usr/bin/{name}")
    live = [argv for _l, _d, argv in welcome.actions(live=True)]
    installed = [argv for _l, _d, argv in welcome.actions(live=False)]
    assert ["nexoris-install"] in live and ["nexoris-install"] not in installed
    assert ["kcmshell6", "kcm_users"] in installed and ["kcmshell6", "kcm_users"] not in live
    for argv in live + installed:
        assert all(isinstance(a, str) and " " not in a for a in argv)


def test_window_shows_real_checks(tmp_path, monkeypatch):
    pytest.importorskip("PySide6")
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
    from PySide6.QtCore import QThreadPool
    from PySide6.QtWidgets import QApplication
    app = QApplication.instance() or QApplication([])
    win = welcome.build_window(live=False)
    win.show()
    end = time.time() + 30
    while not win.checks_done and time.time() < end:
        app.processEvents()
        QThreadPool.globalInstance().waitForDone(50)
    assert win.checks_done
    for name, label in win.status_labels.items():
        assert "checking" not in label.text(), name
    # The firewall line reflects this machine (systemd may not run in a container: "Unknown").
    assert sysinfo.firewall_status().label in win.status_labels["Firewall"].text()
    win.show_box.setChecked(False)
    assert welcome.load_settings() == {"show_at_login": False}
    win.close()
