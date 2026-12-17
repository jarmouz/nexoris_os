"""Verified release installer, exercised end to end against a local HTTPS server.

The server imitates the GitHub API and asset downloads (including a redirect to
object storage), with a test certificate authority. Real GitHub release
downloads are not reachable from the build machine, so this is how the
download, verification and install logic is tested.
"""

from __future__ import annotations

import hashlib
import io
import json
import shutil
import ssl
import subprocess
import tarfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from nexoris_cc import release
from nexoris_cc.catalog import Tool


def tool(tool_id: str, install: dict) -> Tool:
    return Tool(id=tool_id, name=tool_id.capitalize(), category="vulnerability", description="test tool here",
                homepage="https://example.invalid", source="https://example.invalid", license="MIT", tier="optional",
                maintenance="active", risk="passive", launcher="cli", binaries=("demo",), install=install,
                docs="https://example.invalid")


def targz(members: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        for name, data in members.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    return buf.getvalue()


class Server:
    """Serves releases: {repo: {"tag": ..., "assets": {name: bytes}}}; asset downloads redirect once."""

    def __init__(self, certdir: Path):
        self.releases: dict[str, dict] = {}
        self.redirect_to: str | None = None
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_GET(self):
                port = self.server.server_address[1]
                if self.path.startswith("/repos/") and self.path.endswith("/releases/latest"):
                    repo = self.path[len("/repos/"):-len("/releases/latest")]
                    rel = outer.releases[repo]
                    body = json.dumps({
                        "tag_name": rel["tag"], "html_url": f"https://localhost/{repo}",
                        "assets": [{"name": n, "browser_download_url": f"https://localhost:{port}/dl/{repo}/{n}"}
                                   for n in rel["assets"]],
                    }).encode()
                    self._send(200, body)
                elif self.path.startswith("/dl/"):
                    target = outer.redirect_to or f"https://localhost:{port}/obj/{self.path[4:]}"
                    self.send_response(302)
                    self.send_header("Location", target)
                    self.end_headers()
                elif self.path.startswith("/obj/"):
                    owner, name, asset = self.path[5:].split("/", 2)
                    self._send(200, outer.releases[f"{owner}/{name}"]["assets"][asset])
                else:
                    self._send(404, b"")

            def _send(self, code, body):
                self.send_response(code)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(certdir / "server.pem", certdir / "server.key")
        self.httpd.socket = ctx.wrap_socket(self.httpd.socket, server_side=True)
        self.port = self.httpd.server_address[1]
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()


@pytest.fixture(scope="module")
def certs(tmp_path_factory):
    d = tmp_path_factory.mktemp("pki")
    run = lambda *a: subprocess.run(a, cwd=d, check=True, capture_output=True)
    run("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", "ca.key", "-out", "ca.pem",
        "-days", "2", "-subj", "/CN=NEXORIS test CA",
        "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign,cRLSign")
    run("openssl", "req", "-newkey", "rsa:2048", "-nodes", "-keyout", "server.key", "-out", "server.csr",
        "-subj", "/CN=localhost")
    (d / "ext").write_text("subjectAltName=DNS:localhost\nbasicConstraints=CA:FALSE\n"
                           "keyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\n"
                           "authorityKeyIdentifier=keyid\n")
    run("openssl", "x509", "-req", "-in", "server.csr", "-CA", "ca.pem", "-CAkey", "ca.key", "-CAcreateserial",
        "-out", "server.pem", "-days", "2", "-extfile", "ext")
    return d


@pytest.fixture
def server(certs, monkeypatch, tmp_path):
    srv = Server(certs)
    monkeypatch.setattr(release, "GITHUB_API", f"https://localhost:{srv.port}")
    monkeypatch.setattr(release, "DOWNLOAD_HOSTS", frozenset({"localhost"}))
    monkeypatch.setattr(release, "_context", lambda: ssl.create_default_context(cafile=str(certs / "ca.pem")))
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "home/.local/share"))
    (tmp_path / "home").mkdir()
    yield srv
    srv.httpd.shutdown()


CHECKSUM_RECIPE = {"method": "release", "url": "https://example.invalid", "verify": "sha256",
                   "github": "acme/demo", "assets": [{"name": "demo_{version}_linux.tar.gz", "binaries": ["demo"]}],
                   "checksums": "demo_{version}_checksums.txt"}


def publish(server, version: str, payload: bytes, tamper: bool = False, extra_members=None):
    archive = targz({f"demo_{version}/README": b"readme", f"demo_{version}/demo": payload, **(extra_members or {})})
    name = f"demo_{version}_linux.tar.gz"
    digest = hashlib.sha256(archive + (b"x" if tamper else b"")).hexdigest()
    server.releases["acme/demo"] = {"tag": f"v{version}", "assets": {
        name: archive, f"demo_{version}_checksums.txt": f"{digest}  {name}\n".encode()}}


def home() -> Path:
    return Path.home()


def test_install_verifies_checksum_and_links_binary(server):
    publish(server, "1.2.0", b"#!/bin/sh\necho demo 1.2.0\n")
    record = release.install(tool("demo", CHECKSUM_RECIPE), log=lambda m: None)
    link = home() / ".local/bin/demo"
    assert link.is_symlink()
    assert subprocess.run([str(link)], capture_output=True, text=True).stdout == "demo 1.2.0\n"
    assert record["version"] == "1.2.0" and record["tag"] == "v1.2.0"
    assert record["verification"]["checksums"] == "demo_1.2.0_checksums.txt"
    assert release.manifest("demo")["binaries"] == ["demo"]
    from nexoris_cc.toolstatus import detect
    status = detect(tool("demo", CHECKSUM_RECIPE))
    assert status.installed and status.version == "1.2.0" and "SHA-256" in status.detail


def test_checksum_mismatch_installs_nothing(server):
    publish(server, "1.2.0", b"payload", tamper=True)
    with pytest.raises(release.ReleaseError, match="checksum mismatch"):
        release.install(tool("demo", CHECKSUM_RECIPE), log=lambda m: None)
    assert not (home() / ".local/bin/demo").exists()
    assert release.manifest("demo") is None


def test_asset_missing_from_checksum_file_is_refused(server):
    publish(server, "1.2.0", b"payload")
    server.releases["acme/demo"]["assets"]["demo_1.2.0_checksums.txt"] = b"0" * 64 + b"  other.tar.gz\n"
    with pytest.raises(release.ReleaseError, match="not listed"):
        release.install(tool("demo", CHECKSUM_RECIPE), log=lambda m: None)


def test_redirect_to_foreign_host_is_refused(server):
    publish(server, "1.2.0", b"payload")
    server.redirect_to = "https://evil.example/demo.tar.gz"
    with pytest.raises(release.ReleaseError, match="only HTTPS from GitHub hosts"):
        release.install(tool("demo", CHECKSUM_RECIPE), log=lambda m: None)


def test_untrusted_certificate_is_refused(server, monkeypatch):
    publish(server, "1.2.0", b"payload")
    monkeypatch.setattr(release, "_context", ssl.create_default_context)  # system CAs: test CA not trusted
    with pytest.raises(release.ReleaseError, match="CERTIFICATE_VERIFY_FAILED"):
        release.install(tool("demo", CHECKSUM_RECIPE), log=lambda m: None)


def test_archive_paths_are_never_used(server):
    # A member named ../../demo must not be written outside the install directory.
    publish(server, "1.2.0", b"good", extra_members={"../../../demo": b"evil"})
    release.install(tool("demo", CHECKSUM_RECIPE), log=lambda m: None)
    target = (home() / ".local/bin/demo").resolve()
    assert release.tool_dir("demo").resolve() in target.parents
    assert not (home().parent / "demo").exists()


def test_update_replaces_version_and_remove_cleans_up(server):
    t = tool("demo", CHECKSUM_RECIPE)
    publish(server, "1.2.0", b"#!/bin/sh\necho old\n")
    release.install(t, log=lambda m: None)
    assert release.update(t, log=lambda m: None) is None  # already latest
    publish(server, "1.3.0", b"#!/bin/sh\necho new\n")
    assert release.update(t, log=lambda m: None)["version"] == "1.3.0"
    assert subprocess.run([str(home() / ".local/bin/demo")], capture_output=True, text=True).stdout == "new\n"
    assert not (release.tool_dir("demo") / "1.2.0").exists()
    release.remove(t, log=lambda m: None)
    assert not (home() / ".local/bin/demo").exists() and not release.tool_dir("demo").exists()


def test_foreign_binary_in_local_bin_is_not_overwritten(server):
    publish(server, "1.2.0", b"payload")
    bindir = home() / ".local/bin"
    bindir.mkdir(parents=True)
    (bindir / "demo").write_text("mine")
    with pytest.raises(release.ReleaseError, match="not managed by NEXORIS"):
        release.install(tool("demo", CHECKSUM_RECIPE), log=lambda m: None)
    assert (bindir / "demo").read_text() == "mine"


@pytest.mark.skipif(shutil.which("minisign") is None, reason="minisign not installed")
def test_minisign_signature_is_required_and_checked(server, tmp_path):
    keys = tmp_path / "keys"
    keys.mkdir()
    subprocess.run(["minisign", "-G", "-W", "-p", str(keys / "pub"), "-s", str(keys / "sec")], check=True,
                   capture_output=True)
    public = (keys / "pub").read_text().splitlines()[1]
    other = tmp_path / "other"
    other.mkdir()
    subprocess.run(["minisign", "-G", "-W", "-p", str(other / "pub"), "-s", str(other / "sec")], check=True,
                   capture_output=True)
    binary = tmp_path / "demo-server_linux-amd64"
    binary.write_bytes(b"#!/bin/sh\necho signed\n")

    def sign(secret: Path) -> bytes:
        subprocess.run(["minisign", "-S", "-s", str(secret), "-m", str(binary), "-t", "demo test release"],
                       check=True, capture_output=True)
        return Path(f"{binary}.minisig").read_bytes()

    recipe = {"method": "release", "url": "https://example.invalid", "verify": "minisign", "github": "acme/demo",
              "assets": [{"name": "demo-server_linux-amd64", "binaries": ["demo-server"]}], "minisign": public}
    server.releases["acme/demo"] = {"tag": "v2.0.0", "assets": {
        "demo-server_linux-amd64": binary.read_bytes(), "demo-server_linux-amd64.minisig": sign(other / "sec")}}
    with pytest.raises(release.ReleaseError, match="signature verification failed"):
        release.install(tool("demo", recipe), log=lambda m: None)
    assert not (home() / ".local/bin/demo-server").exists()

    server.releases["acme/demo"]["assets"]["demo-server_linux-amd64.minisig"] = sign(keys / "sec")
    record = release.install(tool("demo", recipe), log=lambda m: None)
    assert record["verification"]["minisign_key"] == public
    assert record["verification"]["trusted_comments"]["demo-server_linux-amd64"] == "demo test release"
    assert subprocess.run([str(home() / ".local/bin/demo-server")], capture_output=True, text=True).stdout == "signed\n"

    del server.releases["acme/demo"]["assets"]["demo-server_linux-amd64.minisig"]
    with pytest.raises(release.ReleaseError, match="no signature"):
        release.install(tool("demo", recipe), log=lambda m: None)


def test_catalog_release_recipes(catalog):
    recipes = {t.id: t.install for t in catalog if t.method == "release" and "github" in t.install}
    assert set(recipes) == {"trivy", "grype", "sliver"}
    assert recipes["sliver"]["minisign"].startswith("RW")
    from nexoris_cc.actions import build_command
    cmd = build_command(catalog.get("trivy"), "install")
    assert cmd.argv[-2:] == ("install", "trivy") and not cmd.privileged
    assert "nexoris_cc.release" in cmd.argv or cmd.argv[0] == "/usr/bin/nexoris-release"
