import pytest

from nexoris_cc.actions import ActionUnavailable, build_command


def test_apt_goes_through_pkexec_helper(catalog):
    cmd = build_command(catalog.get("docker"), "install")
    assert cmd.privileged
    assert cmd.argv[:3] == ("pkexec", "/usr/libexec/nexoris/nexoris-helper", "apt-install")
    assert cmd.argv[3:] == ("docker.io", "docker-cli", "docker-compose")


def test_every_tool_yields_argv_or_explanation(catalog, monkeypatch):
    import nexoris_cc.actions as actions
    monkeypatch.setattr(actions.shutil, "which", lambda b: f"/usr/bin/{b}")
    for tool in catalog:
        for op in ("install", "update", "remove"):
            try:
                cmd = build_command(tool, op)
            except ActionUnavailable as exc:
                assert str(exc)
                continue
            assert isinstance(cmd.argv, tuple) and all(isinstance(a, str) for a in cmd.argv)
            assert not any(c in " ".join(cmd.argv) for c in (";", "|", "&&", "`", "$("))
            assert not cmd.privileged or cmd.argv[0] == "pkexec"


def test_release_without_recipe_and_vendor_are_manual(catalog):
    with pytest.raises(ActionUnavailable, match="verify"):
        build_command(catalog.get("autopsy"), "install")
    with pytest.raises(ActionUnavailable, match="vendor"):
        build_command(catalog.get("burpsuite-community"), "install")


def test_compose_services_are_deferred_to_lab_manager(catalog, monkeypatch):
    import nexoris_cc.actions as actions
    monkeypatch.setattr(actions.shutil, "which", lambda b: f"/usr/bin/{b}")
    with pytest.raises(ActionUnavailable, match="Lab manager"):
        build_command(catalog.get("bloodhound-ce"), "install")


def test_missing_toolchain_is_reported(catalog, monkeypatch):
    import nexoris_cc.actions as actions
    monkeypatch.setattr(actions.shutil, "which", lambda b: None)
    with pytest.raises(ActionUnavailable, match="golang-go"):
        build_command(catalog.get("nuclei"), "install")


def test_git_clone_targets_user_dir(catalog, monkeypatch, tmp_path):
    import nexoris_cc.actions as actions
    monkeypatch.setattr(actions.shutil, "which", lambda b: f"/usr/bin/{b}")
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path))
    cmd = build_command(catalog.get("responder"), "install")
    assert cmd.argv[:4] == ("git", "clone", "--depth", "1")
    assert cmd.argv[4] == "--"
    assert cmd.argv[-1].startswith(str(tmp_path))
