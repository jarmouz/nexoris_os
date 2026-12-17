"""Unit tests for the Metasploitable VM launcher (argv only; no VM is booted)."""

import importlib.util
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[3]
spec = importlib.util.spec_from_file_location("nx_msf", REPO / "scripts" / "lab" / "metasploitable.py")
msf = importlib.util.module_from_spec(spec)
spec.loader.exec_module(msf)


def test_restricted_networking_and_loopback_forwards():
    argv = msf.run_args(Path("/x/Metasploitable.vmdk"), use_kvm=False)
    netdev = argv[argv.index("-netdev") + 1]
    assert "restrict=on" in netdev
    # every forward uses the hyphen host/guest separator and binds to 127.0.0.1
    fwds = [p for p in netdev.split(",") if p.startswith("hostfwd=")]
    assert fwds
    for f in fwds:
        assert f.startswith("hostfwd=tcp:127.0.0.1:")
        host_guest = f.split("127.0.0.1:")[1]
        assert "-:" in host_guest            # <hostport>-:<guestport>
    # ssh is remapped to 2222 so it never clashes with a host sshd
    assert any("2222-:22" in f for f in fwds)


def test_no_kvm_flag_when_disabled():
    argv = msf.run_args(Path("/x/d.vmdk"), use_kvm=False)
    assert "-enable-kvm" not in argv


def test_kvm_flag_when_enabled():
    argv = msf.run_args(Path("/x/d.vmdk"), use_kvm=True)
    assert "-enable-kvm" in argv and "host" in argv


def test_pinned_checksum_present():
    # the archive checksum must be pinned (not the placeholder)
    assert msf.ZIP_SHA256 != "@SHA256@"
    assert len(msf.ZIP_SHA256) == 64
