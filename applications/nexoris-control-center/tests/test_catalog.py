import shutil

import pytest
import yaml

from nexoris_cc.catalog import DEBIAN_PACKAGE_RE, CatalogError, load_catalog

REQUIRED_TOOLS = {
    # Section 5 of the specification, by catalog id.
    "nmap", "masscan", "amass", "subfinder", "theharvester", "recon-ng", "spiderfoot", "dnsrecon", "whatweb",
    "assetfinder", "pd-httpx", "katana", "burpsuite-community", "zaproxy", "nikto", "wapiti", "sqlmap",
    "gobuster", "feroxbuster", "dirsearch", "ffuf", "nuclei", "wpscan", "testssl", "wireshark", "tcpdump",
    "tshark", "ettercap", "bettercap", "responder", "netcat", "socat", "openssl", "aircrack-ng", "greenbone",
    "lynis", "trivy", "grype", "checkov", "semgrep", "nmap-nse", "metasploit", "impacket", "netexec",
    "bloodhound-ce", "caldera", "atomic-red-team", "sliver", "havoc", "kerbrute", "certipy", "autopsy",
    "sleuthkit", "volatility3", "yara", "clamav", "velociraptor", "plaso", "timesketch", "binwalk", "foremost",
    "exiftool", "john", "hashcat", "hydra", "cewl", "crunch", "seclists", "prowler", "scoutsuite", "pacu",
    "docker", "podman", "kubectl", "kube-bench", "sharphound", "ldap-utils", "enum4linux-ng", "samba-clients",
}


def test_catalog_loads(catalog):
    assert len(catalog) >= 80
    assert len(catalog.categories) == 9


def test_every_specified_tool_is_present(catalog):
    assert REQUIRED_TOOLS - set(catalog.tools) == set()


def test_apt_packages_are_valid_debian_names(catalog):
    for pkg in catalog.allowed_apt_packages():
        assert DEBIAN_PACKAGE_RE.match(pkg), pkg


def test_offensive_tools_are_never_core_passive(catalog):
    for tool in catalog:
        if tool.risk in ("intrusive", "exploit"):
            assert tool.tier != "core" or tool.risk != "passive"
        if tool.risk == "exploit":
            assert tool.needs_authorization_warning


def test_cross_category_membership(catalog):
    ad = {t.id for t in catalog.by_category("active-directory")}
    assert {"impacket", "netexec", "certipy", "kerbrute", "bloodhound-ce", "ldap-utils"} <= ad


def test_search(catalog):
    assert {t.id for t in catalog.search("kerberos")} >= {"kerbrute"}
    assert all(t.tier == "core" for t in catalog.search(tiers=["core"]))
    assert catalog.search("no-such-tool-xyz") == []


def test_known_debian_pitfalls_are_encoded(catalog):
    # python3-certipy in Debian is an unrelated project.
    assert catalog.get("certipy").method == "pipx"
    # Debian's 'autopsy' package is the legacy 2.x web UI.
    assert catalog.get("autopsy").method == "release"
    # Plaso commands are prefixed in Debian.
    assert "plaso-log2timeline" in catalog.get("plaso").binaries
    # The docker CLI is a separate package in trixie.
    assert "docker-cli" in catalog.get("docker").apt_packages


def _copy_catalog(tmp_path, catalog_dir):
    dst = tmp_path / "cat"
    shutil.copytree(catalog_dir, dst)
    return dst


@pytest.mark.parametrize("mutation, message", [
    (lambda t: t.update(tier="legendary"), "tier"),
    (lambda t: t["install"].update(method="curl-pipe-bash"), "method"),
    (lambda t: t["install"].update(package="Bad Name; rm -rf /"), "package"),
    (lambda t: t.pop("license"), "license"),
    (lambda t: t.update(unexpected="x"), "unexpected"),
])
def test_schema_rejects_bad_entries(tmp_path, mutation, message):
    from conftest import REPO
    dst = _copy_catalog(tmp_path, REPO / "tools/catalog")
    path = dst / "network.yaml"
    data = yaml.safe_load(path.read_text())
    mutation(data["tools"][0])
    path.write_text(yaml.safe_dump(data))
    with pytest.raises(CatalogError):
        load_catalog(dst)


def test_duplicate_ids_rejected(tmp_path):
    from conftest import REPO
    dst = _copy_catalog(tmp_path, REPO / "tools/catalog")
    data = yaml.safe_load((dst / "network.yaml").read_text())
    data["tools"].append(dict(data["tools"][0]))
    (dst / "network.yaml").write_text(yaml.safe_dump(data))
    with pytest.raises(CatalogError, match="duplicate tool id"):
        load_catalog(dst)
