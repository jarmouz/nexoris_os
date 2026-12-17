"""Smoke tests for the nexoris-lab CLI, driving it with a fake engine."""

from __future__ import annotations

import json

import pytest

from nexoris_cc import lab, lab_cli
from tests.test_lab import FakeRunner, REPO_LAB


@pytest.fixture
def patched(monkeypatch):
    """Make lab_cli build a Lab backed by a fake runner with a scripted table."""
    replies = {}

    def fake_lab(*a, **k):
        apps = lab.load_apps(REPO_LAB)
        eng = lab.Engine("podman", runner=FakeRunner(replies))
        return lab.Lab(engine=eng, apps=apps, base=REPO_LAB, log=k.get("log"))

    monkeypatch.setattr(lab_cli, "Lab", fake_lab)
    return replies


def test_list_runs(patched, capsys):
    patched[("ps", "-a")] = lab.Result(0, "[]", "")
    patched[("image", "inspect")] = lab.Result(1, "", "")
    assert lab_cli.main(["list"]) == 0
    out = capsys.readouterr().out
    assert "juice-shop" in out and "webgoat" in out and "ad-lab" in out


def test_urls_loopback(patched, capsys):
    assert lab_cli.main(["urls", "juice-shop"]) == 0
    out = capsys.readouterr().out
    assert "http://127.0.0.1:3000/" in out


def test_up_requires_confirmation(patched, capsys, monkeypatch):
    patched[("ps", "-a")] = lab.Result(0, "[]", "")
    monkeypatch.setattr("sys.stdin.isatty", lambda: True)
    monkeypatch.setattr("builtins.input", lambda *_: "no")
    assert lab_cli.main(["up", "juice-shop"]) == 1   # declined
    assert "cancelled" in capsys.readouterr().err


def test_unknown_app_is_error(patched):
    assert lab_cli.main(["status", "nope"]) == 2


def test_verify_reports_isolation(patched, capsys, monkeypatch):
    info = [{"internal": True, "name": "nexoris-lab", "network_interface": "nxlab0"}]
    patched[("network", "inspect")] = lab.Result(0, json.dumps(info), "")
    # short-circuit the container probe so no engine is needed
    monkeypatch.setattr(lab.Lab, "probe", lambda self, net, image=None: {
        "HOST": "blocked", "EGRESS": "blocked", "EGRESS6": "blocked", "DNS": "blocked", "ROUTE": "none"})
    rc = lab_cli.main(["verify"])
    out = capsys.readouterr().out
    assert "ok" in out
    assert rc in (0, 3)
