"""Build the NEXORIS .deb packages and inspect their contents, metadata and reproducibility."""

import hashlib
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
pytestmark = pytest.mark.skipif(shutil.which("dpkg-deb") is None, reason="dpkg-deb not available")


@pytest.fixture(scope="module")
def debs(tmp_path_factory):
    out = tmp_path_factory.mktemp("debs")
    env = dict(os.environ, SOURCE_DATE_EPOCH="1767225600", QT_QPA_PLATFORM="offscreen")
    subprocess.run([sys.executable, str(REPO / "scripts/packaging/build_debs.py"), "--out", str(out)], check=True, env=env)
    return {p.name.split("_")[0]: p for p in out.glob("*.deb")}


def contents(deb):
    out = subprocess.run(["dpkg-deb", "-c", str(deb)], capture_output=True, text=True, check=True).stdout
    return {line.split()[-1].lstrip("."): line.split()[:2] for line in out.splitlines()}


def field(deb, name):
    return subprocess.run(["dpkg-deb", "-f", str(deb), name], capture_output=True, text=True, check=True).stdout.strip()


def test_four_packages_built(debs):
    assert set(debs) == {"nexoris-control-center", "nexoris-branding", "nexoris-hardening", "nexoris-terminal"}


def test_control_center_contents(debs):
    files = contents(debs["nexoris-control-center"])
    perms, owner = files["/usr/libexec/nexoris/nexoris-helper"]
    assert perms == "-rwxr-xr-x" and owner == "root/root"
    for f in ("/usr/bin/nexoris-control-center", "/usr/bin/nexoris-scope",
              "/usr/share/polkit-1/actions/org.nexoris.helper.policy",
              "/usr/share/applications/org.nexoris.ControlCenter.desktop",
              "/usr/lib/python3/dist-packages/nexoris_cc/app.py", "/usr/share/nexoris/catalog/redteam.yaml"):
        assert f in files, f
    assert all(owner == "root/root" for _, owner in files.values())
    assert not any("__pycache__" in f for f in files)
    assert all(not p.startswith("-") or p[5] != "w" and p[8] != "w" for p, _ in files.values())  # nothing g/o-writable
    deps = field(debs["nexoris-control-center"], "Depends")
    assert "python3-pyside6.qtwidgets" in deps and "pkexec" in deps


def test_hardening_conffiles(debs):
    deb = debs["nexoris-hardening"]
    with_conffiles = subprocess.run(["dpkg-deb", "--ctrl-tarfile", str(deb)], capture_output=True, check=True).stdout
    import io
    import tarfile
    tar = tarfile.open(fileobj=io.BytesIO(with_conffiles))
    conffiles = tar.extractfile("./conffiles").read().decode().split()
    assert "/etc/nexoris/nftables.nft" in conffiles
    assert "/usr/lib/systemd/system/nftables.service.d/50-nexoris.conf" in contents(deb)


def test_branding_diverts_os_release(debs):
    import io
    import tarfile
    ctrl = subprocess.run(["dpkg-deb", "--ctrl-tarfile", str(debs["nexoris-branding"])], capture_output=True,
                          check=True).stdout
    preinst = tarfile.open(fileobj=io.BytesIO(ctrl)).extractfile("./preinst").read().decode()
    assert "dpkg-divert --package nexoris-branding --add --rename" in preinst
    files = contents(debs["nexoris-branding"])
    assert "/usr/lib/os-release" in files
    assert "/usr/share/wallpapers/Nexoris/contents/images/3840x2160.png" in files


def test_builds_are_reproducible(debs, tmp_path):
    env = dict(os.environ, SOURCE_DATE_EPOCH="1767225600", QT_QPA_PLATFORM="offscreen")
    subprocess.run([sys.executable, str(REPO / "scripts/packaging/build_debs.py"), "--out", str(tmp_path),
                    "nexoris-control-center", "nexoris-hardening", "nexoris-terminal"], check=True, env=env)
    for name in ("nexoris-control-center", "nexoris-hardening", "nexoris-terminal"):
        a = hashlib.sha256(debs[name].read_bytes()).hexdigest()
        b = hashlib.sha256(next(tmp_path.glob(f"{name}_*.deb")).read_bytes()).hexdigest()
        assert a == b, f"{name} is not reproducible"


@pytest.mark.skipif(os.geteuid() != 0, reason="needs root for dpkg --root install test")
def test_control_center_installs_into_scratch_root(debs, tmp_path):
    """Unpack (not configure) into a scratch admindir to prove the archive is well-formed."""
    root = tmp_path / "root"
    (root / "var/lib/dpkg/updates").mkdir(parents=True)
    (root / "var/lib/dpkg/info").mkdir(parents=True)
    (root / "var/lib/dpkg/status").write_text("")
    result = subprocess.run(["dpkg", "--root", str(root), "--force-depends", "--force-script-chrootless",
                             "--unpack", str(debs["nexoris-control-center"])], capture_output=True, text=True)
    assert result.returncode == 0, result.stderr
    assert (root / "usr/libexec/nexoris/nexoris-helper").exists()
