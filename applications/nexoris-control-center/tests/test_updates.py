"""Update tracking, provenance and dependency details."""

from __future__ import annotations

import shutil

import pytest

from nexoris_cc import updates
from nexoris_cc.toolstatus import ToolStatus

POLICY = """nmap:
  Installed: 7.95+dfsg-3
  Candidate: 7.95+dfsg-3
  Version table:
 *** 7.95+dfsg-3 500
        500 http://deb.debian.org/debian trixie/main amd64 Packages
        100 /var/lib/dpkg/status
"""

NOT_INSTALLED = """masscan:
  Installed: (none)
  Candidate: 2:1.3.2+ds1-2
  Version table:
     2:1.3.2+ds1-2 500
        500 http://deb.debian.org/debian trixie/main amd64 Packages
"""


def test_apt_origin_prefers_installed_version_and_skips_dpkg_status():
    assert updates.apt_origin("nmap", POLICY) == "http://deb.debian.org/debian trixie/main amd64 Packages"
    assert updates.apt_origin("masscan", NOT_INSTALLED) == "http://deb.debian.org/debian trixie/main amd64 Packages"
    assert updates.apt_origin("x", "") == ""


@pytest.mark.skipif(shutil.which("dpkg") is None, reason="needs dpkg")
def test_debian_version_comparison_uses_dpkg_rules():
    assert updates.debian_newer("1:1.0-1", "2.0-1")          # epoch wins
    assert updates.debian_newer("7.95+dfsg-3", "7.95+dfsg-2")
    assert not updates.debian_newer("1.0~rc1-1", "1.0-1")   # tilde sorts before release


def test_pypi_update_detected(catalog, monkeypatch):
    calls = []
    monkeypatch.setattr(updates, "_get_json", lambda url: calls.append(url) or {"info": {"version": "1.190.0"}})
    info = updates.check(catalog.get("semgrep"), ToolStatus(True, "1.189.0"))
    assert calls == ["https://pypi.org/pypi/semgrep/json"]
    assert info.available and info.latest == "1.190.0" and info.label == "update available: 1.190.0"
    same = updates.check(catalog.get("semgrep"), ToolStatus(True, "1.190.0"))
    assert same.available is False and same.label == "up to date"


def test_pipx_from_git_is_not_version_tracked(catalog, monkeypatch):
    monkeypatch.setattr(updates, "_get_json", lambda url: pytest.fail("no network expected"))
    info = updates.check(catalog.get("netexec"), ToolStatus(True, "1.4.0"))
    assert info.available is None and "git" in info.label


def test_go_update_uses_build_info_module(catalog, monkeypatch, tmp_path):
    binary = tmp_path / "nuclei"
    binary.write_text("")
    monkeypatch.setattr(updates, "find_binary", lambda name: binary)
    monkeypatch.setattr(updates, "go_build_info", lambda b: ("github.com/projectdiscovery/nuclei/v3", "v3.10.0"))
    seen = []
    monkeypatch.setattr(updates, "_get_json", lambda url: seen.append(url) or {"Version": "v3.11.1"})
    info = updates.check(catalog.get("nuclei"), ToolStatus(True, ""))
    assert seen == ["https://proxy.golang.org/github.com/projectdiscovery/nuclei/v3/@latest"]
    assert info.installed == "v3.10.0" and info.latest == "v3.11.1" and info.available


def test_network_errors_are_reported_not_raised(catalog, monkeypatch):
    def boom(url):
        raise OSError("network unreachable")
    monkeypatch.setattr(updates, "_get_json", boom)
    info = updates.check(catalog.get("semgrep"), ToolStatus(True, "1.0"))
    assert info.error and "network unreachable" in info.label and info.available is None


def test_not_installed_and_untracked(catalog):
    assert updates.check(catalog.get("semgrep"), ToolStatus(False)).source == "not installed"
    info = updates.check(catalog.get("zaproxy"), ToolStatus(True, "stable"))
    assert info.available is None


def test_provenance_statements(catalog, monkeypatch):
    real_run = updates._run
    monkeypatch.setattr(updates, "_run", lambda argv, timeout=30: (1, "") if argv[0] == "apt-cache" else real_run(argv))
    assert "sum.golang.org" in updates.provenance(catalog.get("nuclei"))
    assert "not signature-verified" in updates.provenance(catalog.get("responder"))
    assert "minisign signature with the key pinned" in updates.provenance(catalog.get("sliver"))
    assert "integrity only" in updates.provenance(catalog.get("trivy"))
    assert "not redistributed" in updates.provenance(catalog.get("burpsuite-community"))
    assert "Manual download" in updates.provenance(catalog.get("autopsy"))
    for tool in catalog:
        assert updates.provenance(tool), tool.id
        assert updates.dependencies(tool), tool.id


def test_license_links():
    assert updates.license_url("GPL-2.0-only") == "https://spdx.org/licenses/GPL-2.0-only.html"
    assert updates.license_url("Apache-2.0 OR MIT") == "https://spdx.org/licenses/Apache-2.0.html"
    assert updates.license_url("LicenseRef-PortSwigger-EULA") == ""


@pytest.mark.network
def test_live_update_sources_answer():
    """Run with -m network: the real PyPI, Go proxy and crates.io endpoints."""
    assert updates._get_json("https://pypi.org/pypi/semgrep/json")["info"]["version"]
    assert updates._get_json("https://proxy.golang.org/github.com/projectdiscovery/nuclei/v3/@latest")["Version"]
    assert updates._get_json("https://crates.io/api/v1/crates/feroxbuster")["crate"]["max_stable_version"]
