"""Unit tests for the isolated lab engine.

These exercise the argv the engine builds and the validation of the lab
definitions with a fake runner, so they need no container engine. The real
rootless-Podman deployment is checked separately (see BUILD-REPORT.md).
"""

from __future__ import annotations

import json

import pytest

from nexoris_cc import lab
from nexoris_cc.lab import Engine, Lab, LabError, load_apps


REPO_LAB = lab._REPO_LAB_DIR


class FakeRunner:
    """Records argv and replies from a scripted table keyed by the first args."""

    def __init__(self, replies=None):
        self.calls = []
        self.replies = replies or {}

    def __call__(self, argv, timeout, stdin):
        self.calls.append(argv)
        # argv[0] is the engine name; match on the sub-command words after it
        for key, res in self.replies.items():
            if tuple(argv[1:1 + len(key)]) == key:
                return res
        return lab.Result(0, "", "")


def engine_with(replies=None):
    return Engine("podman", runner=FakeRunner(replies))


# --- definitions ---------------------------------------------------------------
def test_shipped_definitions_load():
    apps = load_apps(REPO_LAB)
    assert {"juice-shop", "webgoat", "dvwa", "ad-lab"} <= set(apps)
    # every registry image is pinned by digest; built images use the local tag
    for app in apps.values():
        for s in app.services:
            if s.build:
                assert s.image.startswith("localhost/nexoris-lab/")
            else:
                assert lab.DIGEST_REF_RE.match(s.image), s.image


def test_juice_shop_snapshots_disabled():
    apps = load_apps(REPO_LAB)
    assert apps["juice-shop"].snapshots is False
    assert apps["webgoat"].snapshots is True


def test_ports_bound_and_unique():
    apps = load_apps(REPO_LAB)
    seen = set()
    for app in apps.values():
        for p in app.ports:
            assert 1024 <= p.host <= 65535
            assert p.host not in seen
            seen.add(p.host)


def test_reject_unpinned_image(tmp_path):
    (tmp_path / "apps").mkdir()
    (tmp_path / "apps" / "x.yaml").write_text(
        "id: web1\nname: X\nservices:\n  - name: app\n    image: docker.io/library/nginx:latest\n")
    with pytest.raises(LabError, match="pinned by digest"):
        load_apps(tmp_path)


def test_reject_duplicate_host_port(tmp_path):
    (tmp_path / "apps").mkdir()
    digest = "docker.io/library/busybox@sha256:" + "0" * 64
    body = ("services:\n  - name: app\n    image: {d}\n"
            "    ports:\n      - {{name: web, container: 80, host: 8080}}\n")
    (tmp_path / "apps" / "a.yaml").write_text("id: aaa\nname: A\n" + body.format(d=digest))
    (tmp_path / "apps" / "b.yaml").write_text("id: bbb\nname: B\n" + body.format(d=digest))
    with pytest.raises(LabError, match="already used"):
        load_apps(tmp_path)


def test_reject_privileged_host_port(tmp_path):
    (tmp_path / "apps").mkdir()
    digest = "docker.io/library/busybox@sha256:" + "0" * 64
    (tmp_path / "apps" / "a.yaml").write_text(
        f"id: aaa\nname: A\nservices:\n  - name: app\n    image: {digest}\n"
        "    ports:\n      - {name: web, container: 80, host: 80}\n")
    with pytest.raises(LabError, match="host port"):
        load_apps(tmp_path)


def test_reject_build_without_local_tag(tmp_path):
    (tmp_path / "apps").mkdir()
    (tmp_path / "apps" / "a.yaml").write_text(
        "id: aaa\nname: A\nservices:\n  - name: app\n    build: build/x\n"
        "    image: docker.io/me/x:1\n")
    with pytest.raises(LabError, match="localhost/nexoris-lab"):
        load_apps(tmp_path)


def test_shell_service_must_exist(tmp_path):
    (tmp_path / "apps").mkdir()
    digest = "docker.io/library/busybox@sha256:" + "0" * 64
    (tmp_path / "apps" / "a.yaml").write_text(
        f"id: aaa\nname: A\nshell: nope\nservices:\n  - name: app\n    image: {digest}\n")
    with pytest.raises(LabError, match="shell service"):
        load_apps(tmp_path)


def test_snapshot_name_validation():
    assert lab.SNAPSHOT_RE.match("clean-state.1")
    assert not lab.SNAPSHOT_RE.match("Bad Name")
    assert not lab.SNAPSHOT_RE.match("../escape")
    assert not lab.SNAPSHOT_RE.match("-leading")


# --- run_args ------------------------------------------------------------------
def _lab(replies=None):
    apps = load_apps(REPO_LAB)
    return Lab(engine=engine_with(replies), apps=apps, base=REPO_LAB), apps


def test_run_args_binds_loopback_and_internal_network():
    lb, apps = _lab()
    app = apps["juice-shop"]
    args = lb.run_args(app, app.services[0])
    assert args[:2] == ["run", "-d"]
    assert "--network" in args and args[args.index("--network") + 1] == "nexoris-lab"
    # every published port is pinned to 127.0.0.1
    pubs = [args[i + 1] for i, a in enumerate(args) if a == "-p"]
    assert pubs and all(p.startswith("127.0.0.1:") for p in pubs)
    assert "--security-opt" in args and "no-new-privileges" in args


def test_run_args_memory_only_on_cgroup_v2():
    apps = load_apps(REPO_LAB)
    app = apps["juice-shop"]
    v2 = Lab(engine=engine_with({("info",): lab.Result(0, "v2", "")}), apps=apps, base=REPO_LAB)
    v1 = Lab(engine=engine_with({("info",): lab.Result(0, "v1", "")}), apps=apps, base=REPO_LAB)
    assert "--memory" in v2.run_args(app, app.services[0])
    assert "--memory" not in v1.run_args(app, app.services[0])


def test_ensure_network_refuses_non_internal():
    info = [{"internal": False, "name": "nexoris-lab"}]
    eng = engine_with({("network", "inspect"): lab.Result(0, json.dumps(info), "")})
    with pytest.raises(LabError, match="not internal"):
        eng.ensure_network()


def test_ensure_network_creates_internal_when_absent():
    eng = engine_with({("network", "inspect"): lab.Result(1, "", "no such network")})
    runner = eng._runner
    # inspect fails forever in this fake, so ensure_network creates then re-inspects (still fails) -> error.
    with pytest.raises(LabError):
        eng.ensure_network()
    created = [c for c in runner.calls if c[1:3] == ["network", "create"]]
    assert created and "--internal" in created[0]
    assert "--interface-name" in created[0] and "nxlab0" in created[0]


def test_snapshot_refused_for_juice_shop():
    lb, _ = _lab({("ps", "-a"): lab.Result(0, "[]", "")})
    with pytest.raises(LabError, match="does not support snapshots"):
        lb.snapshot("juice-shop", "try")


def test_stop_only_targets_present_containers():
    running = [{"Names": ["nxlab-webgoat-app"], "State": "running",
                "Labels": {"org.nexoris.lab.service": "app"}}]
    lb, _ = _lab({("ps", "-a"): lab.Result(0, json.dumps(running), "")})
    lb.stop("webgoat")
    stop_calls = [c for c in lb.engine._runner.calls if c[1] == "stop"]
    assert stop_calls and "nxlab-webgoat-app" in stop_calls[0]


def test_up_rejects_busy_port(monkeypatch):
    lb, _ = _lab({("ps", "-a"): lab.Result(0, "[]", "")})
    monkeypatch.setattr(lb, "_port_free", lambda port: False)
    with pytest.raises(LabError, match="already in use"):
        lb.up("juice-shop")
