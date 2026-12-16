"""Integration changes use isolated workspaces and mocked Windows registry."""
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from miniguard.management import integrations
from miniguard.launcher import native_host


@pytest.fixture
def manager(tmp_path):
    workspace = tmp_path / "project"
    workspace.mkdir()
    return integrations.IntegrationManager(tmp_path / "data", workspace)


def component(manager, client, operation="prepare"):
    return manager.component_apply(client, operation, manager.component_preview(client, operation)["version"])


def apply(manager, client, options):
    return manager.apply(client, options, manager.preview(client, options)["version"])


@pytest.fixture
def registry(monkeypatch):
    values = {}
    monkeypatch.setattr(integrations.sys, "platform", "win32")
    monkeypatch.setattr(integrations, "native_host_registration", lambda browser: values.get(browser))
    original_install = native_host.install_native_messaging_manifest

    def install(**kwargs):
        browser = kwargs["browser"]
        register = kwargs.pop("register_windows_registry", True)
        manifest = original_install(**kwargs, register_windows_registry=False)
        if register:
            values[browser] = str(manifest)
        return manifest

    def remove(browser, manifest):
        if browser in values:
            assert values[browser] == str(manifest)
            del values[browser]

    monkeypatch.setattr(integrations, "install_native_messaging_manifest", install)
    monkeypatch.setattr(integrations, "remove_native_host_registration", remove)
    def set_registration(browser, value, *, expected):
        if values.get(browser) != expected:
            raise ValueError("Native host registration changed externally")
        values[browser] = value
    monkeypatch.setattr(integrations, "set_native_host_registration", set_registration)
    return values


def test_browser_default_windows_install_detection(manager, tmp_path, monkeypatch):
    monkeypatch.setattr(integrations.sys, "platform", "win32")
    monkeypatch.setattr(integrations.shutil, "which", lambda name: None)
    monkeypatch.setenv("PROGRAMFILES", str(tmp_path / "programs"))
    for variable in ("PROGRAMFILES(X86)", "LOCALAPPDATA"):
        monkeypatch.delenv(variable, raising=False)
    executable = tmp_path / "programs" / "Microsoft/Edge/Application/msedge.exe"
    executable.parent.mkdir(parents=True)
    executable.write_bytes(b"not executed")
    cards = {card["id"]: card for card in manager.list()}
    assert cards["edge"]["detected"] and not cards["chrome"]["detected"]
    assert cards["edge"]["version"] == "未检测"
    preview = manager.preview("cursor", {"enabled": True})
    assert str(manager.workspace) not in json.dumps(preview)
    assert "工作区" in preview["changes"][0]


def test_reads_preview_no_side_effects(manager):
    assert len(manager.list()) == 5
    for item in manager.list():
        assert {"id", "name", "group", "enabled", "status", "scope", "note", "manual_steps"} <= item.keys()
        assert item["verified"] is False
    manager.preview("cursor", {"enabled": True})
    manager.preview("codex", {"enabled": True})
    assert not manager.data_dir.exists()
    assert not list(manager.workspace.iterdir())


@pytest.mark.parametrize("bad", [{"enabled": 1}, {"enabled": True, "argv": ["calc"]},
                                 {"enabled": True, "env": {}}, {"enabled": True, "workspace": "/tmp"}])
def test_closed_options(manager, bad):
    with pytest.raises(ValueError):
        manager.preview("codex", bad)


def test_confirmation_bound_to_client_options_state(manager):
    with pytest.raises(ValueError):
        manager.preview("unknown", {"enabled": True})
    version = manager.preview("codex", {"enabled": True})["version"]
    with pytest.raises(ValueError, match="stale"):
        manager.apply("claude", {"enabled": True}, version)
    with pytest.raises(ValueError, match="stale"):
        manager.apply("codex", {"enabled": False}, version)
    apply(manager, "claude", {"enabled": True})
    with pytest.raises(ValueError, match="stale"):
        manager.apply("codex", {"enabled": True}, version)


def test_cli_enable_only_launch_no_global_config(manager):
    result = apply(manager, "codex", {"enabled": True})
    assert result["status"] == "protected_launch_available"
    assert not list(manager.workspace.iterdir())
    assert not list(manager.data_dir.rglob("config.toml"))
    apply(manager, "codex", {"enabled": False})
    with pytest.raises(ValueError, match="Enable"):
        manager.launch("codex")


def test_fixed_terminal_launch(manager, monkeypatch):
    apply(manager, "claude", {"enabled": True})
    monkeypatch.setattr(integrations.sys, "platform", "win32")
    monkeypatch.setattr(manager, "_resolved_client", lambda client: "C:/trusted/" + client + ".cmd")
    monkeypatch.setattr(integrations.subprocess, "CREATE_NEW_CONSOLE", 16, raising=False)
    calls = []
    monkeypatch.setattr(integrations.subprocess, "Popen",
                        lambda *args, **kwargs: calls.append((args, kwargs)) or SimpleNamespace(pid=42))
    assert manager.launch("claude")["status"] == "launch_requested"
    args, kwargs = calls[0]
    assert args[0] == [integrations.sys.executable, "-m", "miniguard", "run", "--workspace", str(manager.workspace), "--", "C:/trusted/claude.cmd"]
    child_env = kwargs.pop("env")
    assert "MINIGUARD_BLOCK_REPORT_TOKEN" not in child_env
    assert kwargs == {"cwd": str(manager.workspace), "shell": False, "creationflags": 16}
    with pytest.raises(ValueError):
        manager.launch("cursor")


def test_cursor_merge_uninstall_preserves_external_items(manager):
    path = manager.workspace / ".cursor" / "hooks.json"
    path.parent.mkdir()
    original = {"version": 1, "custom": 7, "hooks": {
        "beforeSubmitPrompt": [{"command": "existing-hook"}], "stop": [{"command": "keep"}]}}
    path.write_text(json.dumps(original), encoding="utf-8")
    assert apply(manager, "cursor", {"enabled": True})["status"] == "configured_unverified"
    document = json.loads(path.read_text(encoding="utf-8"))
    assert document["hooks"]["beforeSubmitPrompt"][0] == {"command": "existing-hook"}
    assert len(document["hooks"]["beforeSubmitPrompt"]) == 2
    assert (manager.root / "cursor-hooks.backup.json").exists()
    apply(manager, "cursor", {"enabled": True})
    assert len(json.loads(path.read_text())["hooks"]["beforeSubmitPrompt"]) == 2
    document["external"] = True
    path.write_text(json.dumps(document), encoding="utf-8")
    apply(manager, "cursor", {"enabled": False})
    assert json.loads(path.read_text(encoding="utf-8")) == {**original, "external": True}


def test_cursor_stale_and_conflict(manager):
    apply(manager, "cursor", {"enabled": True})
    path = manager.workspace / ".cursor" / "hooks.json"
    version = manager.preview("cursor", {"enabled": False})["version"]
    document = json.loads(path.read_text(encoding="utf-8"))
    document["external"] = 9
    path.write_text(json.dumps(document), encoding="utf-8")
    with pytest.raises(ValueError, match="stale"):
        manager.apply("cursor", {"enabled": False}, version)
    document["hooks"]["beforeSubmitPrompt"][0]["command"] = "changed"
    path.write_text(json.dumps(document), encoding="utf-8")
    with pytest.raises(ValueError, match="externally"):
        manager.preview("cursor", {"enabled": False})
    assert next(item for item in manager.list() if item["id"] == "cursor")["status"] == "conflict"


def test_cursor_new_file_and_empty_original_event_restore(manager):
    apply(manager, "cursor", {"enabled": True})
    path = manager.workspace / ".cursor" / "hooks.json"
    apply(manager, "cursor", {"enabled": False})
    assert not path.exists()
    original = {"hooks": {"beforeSubmitPrompt": []}}
    path.write_text(json.dumps(original), encoding="utf-8")
    apply(manager, "cursor", {"enabled": True})
    apply(manager, "cursor", {"enabled": False})
    assert json.loads(path.read_text(encoding="utf-8")) == original


def test_browser_separate_cleanup_and_manual_status(manager, registry):
    component(manager, "chrome")
    chrome = apply(manager, "chrome", {"enabled": True})
    component(manager, "edge")
    edge = apply(manager, "edge", {"enabled": True})
    assert chrome["status"] == edge["status"] == "pending_manual_extension"
    assert chrome["manual_steps"] and not chrome["verified"]
    assert registry["chrome"] != registry["edge"]
    edge_manifest = Path(registry["edge"])
    edge_bytes = edge_manifest.read_bytes()
    apply(manager, "chrome", {"enabled": False})
    assert "chrome" in registry
    component(manager, "chrome", "uninstall")
    assert "chrome" not in registry
    assert Path(registry["edge"]).read_bytes() == edge_bytes
    assert not (manager.browser_root / "chrome" / edge_manifest.name).exists()
    result = next(item for item in manager.list() if item["id"] == "chrome")
    assert "移除" in result["manual_steps"][0]


def test_browser_foreign_ownership_and_modified_files(manager, registry):
    registry["chrome"] = "C:/external/host.json"
    with pytest.raises(ValueError, match="not owned"):
        manager.component_preview("chrome", "prepare")
    del registry["chrome"]
    component(manager, "chrome")
    manifest = Path(registry["chrome"])
    manifest.write_text("changed", encoding="utf-8")
    with pytest.raises(ValueError, match="externally"):
        manager.preview("chrome", {"enabled": False})
    assert manifest.read_text() == "changed"


def test_browser_peer_dependency_blocks_cleanup(manager, registry):
    component(manager, "chrome")
    registry["edge"] = registry["chrome"]
    with pytest.raises(ValueError, match="depends"):
        manager.preview("chrome", {"enabled": False})
    assert Path(registry["edge"]).exists()


@pytest.mark.parametrize("extension_id", ["", "a" * 31, "q" * 32, "a/../" * 8, "x\n"])
def test_extension_id_validation(manager, registry, extension_id):
    with pytest.raises(ValueError, match="options"):
        manager.preview("chrome", {"enabled": True, "extension_id": extension_id})


def test_resolution_ignores_workspace_and_relative_path(manager, tmp_path, monkeypatch):
    trusted = tmp_path / "trusted"
    trusted.mkdir()
    (trusted / "codex.cmd").write_text("trusted")
    (manager.workspace / "codex.exe").write_text("untrusted")
    monkeypatch.setattr(integrations.os, "get_exec_path", lambda: [str(manager.workspace), ".", str(trusted)])
    assert manager._resolved_client("codex") == str((trusted / "codex.cmd").resolve())
    (trusted / "codex.cmd").unlink()
    with pytest.raises(ValueError, match="absolute PATH"):
        manager._resolved_client("codex")


def test_doctor_synthetic_only(manager, monkeypatch):
    from miniguard.launcher import doctor
    async def fake_checks():
        return doctor.DoctorReport("mock", (doctor.DoctorCheckResult("synthetic", True, "loopback"),))
    monkeypatch.setattr(doctor, "run_doctor_checks", fake_checks)
    report = manager.doctor()
    assert report["all_passed"] and not report["verified"]
    assert not manager.data_dir.exists()


@pytest.mark.parametrize("client", ["cursor", "chrome"])
def test_state_write_failure_rolls_back_configuration(manager, registry, monkeypatch, client):
    original_write = integrations._atomic_write
    def fail_state(path, content):
        if path in (manager.state_path, manager.browser_state_path):
            raise OSError("state write failure")
        original_write(path, content)
    monkeypatch.setattr(integrations, "_atomic_write", fail_state)
    options = {"enabled": True}
    with pytest.raises(OSError, match="state write failure"):
        if client == "chrome":
            component(manager, client)
        else:
            apply(manager, client, options)
    assert not manager.state_path.exists()
    if client == "cursor":
        assert not (manager.workspace / ".cursor" / "hooks.json").exists()
    else:
        assert "chrome" not in registry
        assert not (manager.browser_root / "chrome" / (native_host.NATIVE_HOST_NAME + ".json")).exists()


@pytest.mark.parametrize("client", ["cursor", "chrome"])
def test_failed_disable_restores_owned_configuration(manager, registry, monkeypatch, client):
    options = {"enabled": True}
    if client == "chrome":
        component(manager, client)
    apply(manager, client, options)
    state_bytes = manager._state_file(client).read_bytes()
    target = (manager.workspace / ".cursor" / "hooks.json" if client == "cursor"
              else Path(registry["chrome"]))
    original_content = target.read_bytes()
    original_write = integrations._atomic_write
    def fail_state(path, content):
        if path in (manager.state_path, manager.browser_state_path):
            raise OSError("state write failure")
        original_write(path, content)
    monkeypatch.setattr(integrations, "_atomic_write", fail_state)
    with pytest.raises(OSError, match="state write failure"):
        apply(manager, client, {"enabled": False})
    assert manager._state_file(client).read_bytes() == state_bytes
    assert target.read_bytes() == original_content
    if client == "chrome":
        assert registry["chrome"] == str(target)
    assert not next(item for item in manager.list() if item["id"] == client)["conflict"]


def test_native_host_browser_selection_and_owned_unregistration(tmp_path, monkeypatch):
    import sys
    values = {}
    touched = []

    class Key:
        def __init__(self, name): self.name = name
        def __enter__(self): return self
        def __exit__(self, *args): pass

    def open_key(root, name, *args):
        if name not in values:
            raise FileNotFoundError(name)
        return Key(name)

    def create_key(root, name):
        touched.append(name)
        values.setdefault(name, {})
        return Key(name)

    fake = SimpleNamespace(HKEY_CURRENT_USER=1, REG_SZ=1, KEY_SET_VALUE=2,
        OpenKey=open_key, CreateKey=create_key,
        SetValueEx=lambda key, name, reserved, kind, value: values[key.name].__setitem__(name, value),
        QueryValueEx=lambda key, name: (values[key.name][name], 1),
        DeleteValue=lambda key, name: values[key.name].pop(name))
    monkeypatch.setitem(sys.modules, "winreg", fake)
    monkeypatch.setattr(native_host.sys, "platform", "win32")
    manifest = native_host.install_native_messaging_manifest(
        extension_id="a" * 32, install_dir=tmp_path, browser="chrome")
    assert touched == [native_host.native_host_registry_key("chrome")]
    key = touched[0]
    values[key]["other"] = "keep"
    assert native_host.native_host_registration("chrome") == str(manifest)
    with pytest.raises(ValueError, match="externally"):
        native_host.remove_native_host_registration("chrome", tmp_path / "other.json")
    native_host.remove_native_host_registration("chrome", manifest)
    assert values[key] == {"other": "keep"}


@pytest.mark.parametrize("enabled", [False, True])
def test_ensure_browser_idempotent_preserves_gate(manager, registry, monkeypatch, enabled):
    monkeypatch.setattr(manager, "_detected", lambda client: True)
    first = manager.ensure_browser_components()
    assert [item["reason_code"] for item in first] == ["prepared", "prepared"]
    assert all(item["prepared"] and item["configured"] and not item["enabled"] for item in first)
    if enabled:
        apply(manager, "chrome", {"enabled": True})
    before = {path: (path.read_bytes(), path.stat().st_mtime_ns)
              for path in manager.data_dir.rglob("*") if path.is_file()}
    registrations = dict(registry)

    def unexpected(*args, **kwargs):
        pytest.fail("Ready components must not be rewritten")

    monkeypatch.setattr(integrations, "install_native_messaging_manifest", unexpected)
    monkeypatch.setattr(integrations, "set_native_host_registration", unexpected)
    monkeypatch.setattr(manager, "_write_state", unexpected)
    second = manager.ensure_browser_components()
    assert [item["reason_code"] for item in second] == ["ready", "ready"]
    assert second[0]["enabled"] is enabled
    assert before == {path: (path.read_bytes(), path.stat().st_mtime_ns)
                      for path in manager.data_dir.rglob("*") if path.is_file()}
    assert registry == registrations


def test_ensure_browser_skips_undetected_and_unsupported(manager, registry, monkeypatch):
    monkeypatch.setattr(manager, "_detected", lambda client: False)
    assert all(item["reason_code"] == "not_detected" for item in manager.ensure_browser_components())
    assert not manager.data_dir.exists() and not registry
    monkeypatch.setattr(integrations.sys, "platform", "linux")
    monkeypatch.setattr(manager, "_detected", lambda client: True)
    assert all(item["reason_code"] == "windows_required" for item in manager.ensure_browser_components())
    assert not manager.data_dir.exists() and not registry
    with pytest.raises(ValueError):
        manager.ensure_browser_component("cursor")


def test_ensure_browser_failure_does_not_block_peer(manager, registry, monkeypatch):
    monkeypatch.setattr(manager, "_detected", lambda client: True)
    original = integrations.install_native_messaging_manifest

    def install(**kwargs):
        if kwargs["browser"] == "chrome":
            raise OSError("private local path and error")
        return original(**kwargs)

    monkeypatch.setattr(integrations, "install_native_messaging_manifest", install)
    results = manager.ensure_browser_components()
    assert results[0]["status"] == "error"
    assert results[0]["reason_code"] == "preparation_failed"
    assert "private" not in json.dumps(results)
    assert results[1]["reason_code"] == "prepared"
    assert results[1]["prepared"] and not results[1]["enabled"]
    assert "chrome" not in registry and "edge" in registry


def test_ensure_browser_unknown_registration_preserved(manager, registry, monkeypatch):
    monkeypatch.setattr(manager, "_detected", lambda client: True)
    foreign = manager.data_dir / "foreign.json"
    foreign.parent.mkdir(parents=True)
    foreign.write_bytes(b"unknown configuration")
    registry["chrome"] = str(foreign)
    results = manager.ensure_browser_components()
    assert results[0]["reason_code"] == "unknown_registration"
    assert results[0]["status"] == "conflict"
    assert registry["chrome"] == str(foreign)
    assert foreign.read_bytes() == b"unknown configuration"
    assert not manager._browser_dir("chrome").exists()
    assert results[1]["reason_code"] == "prepared"


def test_ensure_browser_managed_modification_preserved(manager, registry, monkeypatch):
    monkeypatch.setattr(manager, "_detected", lambda client: True)
    component(manager, "chrome")
    script = manager._browser_dir("chrome") / "miniguard_native_host.bat"
    script.write_bytes(b"externally modified")
    before = dict(registry), manager.browser_state_path.read_bytes(), script.read_bytes()
    result = manager.ensure_browser_component("chrome")
    assert result["status"] == "conflict" and result["reason_code"] == "managed_modified"
    assert before == (dict(registry), manager.browser_state_path.read_bytes(), script.read_bytes())


def test_ensure_browser_auto_migrates_known_legacy(manager, registry, monkeypatch):
    monkeypatch.setattr(manager, "_detected", lambda client: True)
    manifest, script = legacy_host(manager, registry)
    originals = manifest.read_bytes(), script.read_bytes()
    results = manager.ensure_browser_components()
    assert [item["reason_code"] for item in results] == ["migrated", "migrated"]
    assert all(item["configured"] and item["prepared"] and not item["enabled"] for item in results)
    assert registry["chrome"] != registry["edge"]
    assert originals == (manifest.read_bytes(), script.read_bytes())
    for client in ("chrome", "edge"):
        backup = Path(manager._state()[client]["migration"]["backup"])
        assert (backup / "manifest.json").read_bytes() == originals[0]
        assert (backup / "launcher.bat").read_bytes() == originals[1]
        assert json.loads((backup / "metadata.json").read_bytes())["registration"] == str(manifest)
    assert all(item["reason_code"] == "ready" for item in manager.ensure_browser_components())


def legacy_host(manager, registry):
    manifest = native_host.install_native_messaging_manifest(extension_id="a" * 32,
        install_dir=manager.data_dir / "native_host", register_windows_registry=False)
    registry["edge"] = registry["chrome"] = str(manifest)
    return manifest, manifest.parent / "miniguard_native_host.bat"


def migrate(manager, client="edge"):
    preview = manager.migration_preview(client)
    assert preview["can_migrate"]
    return manager.migrate(client, preview["version"])


def test_migration_prepared_restore_and_peer_preserved(manager, registry):
    from miniguard.management.browser_extension import EXTENSION_ID
    manifest, script = legacy_host(manager, registry)
    originals = manifest.read_bytes(), script.read_bytes()
    preview = manager.migration_preview("edge")
    assert preview["reason_code"] == "legacy_migratable"
    assert preview["current_registration"] == str(manifest)
    assert not manager.state_path.exists()
    card = next(card for card in manager.list() if card["id"] == "edge")
    assert card["can_migrate"] and card["conflict_code"] == "legacy_migratable"
    card = manager.migrate("edge", preview["version"])
    assert card["prepared"] and not card["enabled"] and card["configured"]
    assert not card["can_migrate"] and card["conflict"] is None
    assert registry["chrome"] == str(manifest) != registry["edge"]
    generated = json.loads(Path(registry["edge"]).read_bytes())
    assert generated["allowed_origins"] == [f"chrome-extension://{EXTENSION_ID}/"]
    owned = manager._state()["edge"]
    backup = Path(owned["migration"]["backup"])
    assert (backup / "manifest.json").read_bytes() == originals[0]
    assert (backup / "launcher.bat").read_bytes() == originals[1]
    assert json.loads((backup / "metadata.json").read_bytes())["registration"] == str(manifest)
    component(manager, "edge", "uninstall")
    assert registry["edge"] == registry["chrome"] == str(manifest)
    assert not (manager.browser_root / "edge" / manifest.name).exists()
    assert (manifest.read_bytes(), script.read_bytes()) == originals


def test_prepared_enable_then_disable_restores_registration(manager, registry):
    manifest, _ = legacy_host(manager, registry)
    migrate(manager)
    card = apply(manager, "edge", {"enabled": True})
    assert card["enabled"] and card["prepared"]
    apply(manager, "edge", {"enabled": False})
    assert registry["edge"] != str(manifest)
    component(manager, "edge", "uninstall")
    assert registry["edge"] == str(manifest)


@pytest.mark.parametrize("change", ["script", "name", "type", "path", "origins", "foreign"])
def test_migration_unknown_refused_without_writes(manager, registry, change):
    manifest, script = legacy_host(manager, registry)
    document = json.loads(manifest.read_bytes())
    if change == "script":
        script.write_text('@echo off\ncalc.exe\n', encoding="utf-8")
    elif change == "foreign":
        registry["edge"] = str(manager.data_dir / "unknown.json")
    else:
        key, value = {"name": ("name", "other"), "type": ("type", "other"),
                      "path": ("path", str(script.parent / "elsewhere.bat")),
                      "origins": ("allowed_origins", ["chrome-extension://" + "q" * 32 + "/"])}[change]
        document[key] = value
        manifest.write_text(json.dumps(document), encoding="utf-8")
    before = dict(registry), manifest.read_bytes(), script.read_bytes()
    preview = manager.migration_preview("edge")
    assert not preview["can_migrate"] and preview["reason_code"] == "unknown_registration"
    with pytest.raises(ValueError, match="unknown_registration"):
        manager.migrate("edge", preview["version"])
    assert before == (dict(registry), manifest.read_bytes(), script.read_bytes())
    assert not manager.root.exists()


@pytest.mark.parametrize("change", ["manifest", "script", "registration", "peer"])
def test_migration_version_binds_legacy_and_both_registrations(manager, registry, change):
    manifest, script = legacy_host(manager, registry)
    version = manager.migration_preview("edge")["version"]
    if change == "manifest":
        manifest.write_bytes(manifest.read_bytes() + b" ")
    elif change == "script":
        script.write_bytes(script.read_bytes() + b"REM changed\n")
    else:
        registry["edge" if change == "registration" else "chrome"] = "C:/external.json"
    with pytest.raises(ValueError, match="stale"):
        manager.migrate("edge", version)
    assert not manager.root.exists()


@pytest.mark.parametrize("action", ["migrate", "disable", "enable"])
def test_migration_state_failure_rolls_back(manager, registry, monkeypatch, action):
    manifest, _ = legacy_host(manager, registry)
    if action != "migrate":
        migrate(manager)
    registrations = dict(registry)
    before = {path: path.read_bytes() for path in manager.browser_root.rglob("*") if path.is_file()}
    original_write = integrations._atomic_write
    def fail_state(path, content):
        if path in (manager.state_path, manager.browser_state_path):
            raise OSError("state write failure")
        original_write(path, content)
    monkeypatch.setattr(integrations, "_atomic_write", fail_state)
    with pytest.raises(OSError, match="state write failure"):
        if action == "migrate":
            migrate(manager)
        else:
            apply(manager, "edge", {"enabled": action == "enable"})
    assert registry == registrations
    assert before == {path: path.read_bytes() for path in manager.browser_root.rglob("*") if path.is_file()}
    assert manifest.exists()


def test_prepared_external_changes_and_shared_dependency(manager, registry):
    legacy_host(manager, registry)
    migrate(manager)
    registry["chrome"] = registry["edge"]
    card = next(card for card in manager.list() if card["id"] == "edge")
    assert card["conflict_code"] == "shared_dependency" and not card["can_migrate"]
    with pytest.raises(ValueError, match="depends"):
        apply(manager, "edge", {"enabled": False})
    registry["chrome"] = "C:/unrelated.json"
    Path(registry["edge"]).write_text("externally changed", encoding="utf-8")
    card = next(card for card in manager.list() if card["id"] == "edge")
    assert card["conflict_code"] == "managed_modified" and not card["can_migrate"]
    with pytest.raises(ValueError, match="externally"):
        apply(manager, "edge", {"enabled": False})


@pytest.mark.parametrize("newline", ["\n", "\r\n", "\r\r\n"])
def test_migration_known_template_newlines(manager, registry, newline):
    _, script = legacy_host(manager, registry)
    script.write_bytes(native_host.native_host_launcher_content().replace("\r\n", newline).encode())
    assert manager.migration_preview("edge")["can_migrate"]


def test_migration_legacy_cli_template(manager, registry):
    _, script = legacy_host(manager, registry)
    script.write_bytes(f'@echo off\r\n"{integrations.sys.executable}" -m miniguard native-host\r\n'.encode())
    assert manager.migration_preview("edge")["can_migrate"]


@pytest.mark.parametrize("target", ["directory", "manifest", "script"])
def test_migration_rejects_symlinks(manager, registry, tmp_path, target):
    manifest, script = legacy_host(manager, registry)
    source = {"directory": manifest.parent, "manifest": manifest, "script": script}[target]
    moved = tmp_path / "moved"
    source.rename(moved)
    try:
        source.symlink_to(moved, target_is_directory=target == "directory")
    except OSError:
        pytest.skip("Windows symlink privilege unavailable")
    assert not manager.migration_preview("edge")["can_migrate"]
    assert not manager.root.exists()


def test_migration_restore_refuses_changed_legacy_or_removed_registration(manager, registry):
    _, script = legacy_host(manager, registry)
    migrate(manager)
    original = script.read_bytes()
    script.write_bytes(b"changed")
    target = registry["edge"]
    with pytest.raises(ValueError, match="externally"):
        component(manager, "edge", "uninstall")
    assert registry["edge"] == target and manager._state()["edge"]["prepared"]
    script.write_bytes(original)
    del registry["edge"]
    with pytest.raises(ValueError, match="externally"):
        component(manager, "edge", "uninstall")
    assert "edge" not in registry
    assert manager._state()["edge"]["prepared"]


def test_migration_toctou_recheck(manager, registry, monkeypatch):
    manifest, _ = legacy_host(manager, registry)
    version = manager.migration_preview("edge")["version"]
    original_write = integrations._atomic_write
    def change_peer(path, content):
        original_write(path, content)
        if path.name == "metadata.json":
            registry["chrome"] = "C:/changed.json"
    monkeypatch.setattr(integrations, "_atomic_write", change_peer)
    with pytest.raises(ValueError, match="stale"):
        manager.migrate("edge", version)
    assert registry["edge"] == str(manifest)
    assert registry["chrome"] == "C:/changed.json"
    assert not manager.state_path.exists()
    assert not (manager.browser_root / "edge" / manifest.name).exists()


def test_browser_global_state_and_versions(manager, registry, tmp_path):
    other_workspace = tmp_path / "other"
    other_workspace.mkdir()
    other = integrations.IntegrationManager(manager.data_dir, other_workspace)
    preview = manager.component_preview("chrome", "prepare")
    assert preview == other.component_preview("chrome", "prepare")
    assert not manager.data_dir.exists()
    card = other.component_apply("chrome", "prepare", preview["version"])
    assert card["configured"] and card["prepared"] and not card["enabled"]
    assert card["gate_revision"] == 0
    script = manager._browser_dir("chrome") / "miniguard_native_host.bat"
    assert "--browser chrome" in script.read_text(encoding="utf-8")
    host = Path(registry["chrome"])
    original = host.read_bytes()
    assert apply(manager, "chrome", {"enabled": True})["gate_revision"] == 1
    assert apply(other, "chrome", {"enabled": True})["gate_revision"] == 1
    assert apply(other, "chrome", {"enabled": False})["gate_revision"] == 2
    assert host.read_bytes() == original
    assert apply(manager, "chrome", {"enabled": True})["gate_revision"] == 3
    assert next(c for c in other.list() if c["id"] == "chrome")["enabled"]
    apply(manager, "codex", {"enabled": True})
    assert not next(c for c in other.list() if c["id"] == "codex")["enabled"]


def test_process_lock_serializes_other_process(manager, tmp_path):
    import subprocess
    import sys
    ready = tmp_path / "ready"
    acquired = tmp_path / "acquired"
    code = (
        "from pathlib import Path; from miniguard.management.integrations import _process_lock; "
        "import sys; Path(sys.argv[2]).write_text('ready'); "
        "\nwith _process_lock(Path(sys.argv[1])): Path(sys.argv[3]).write_text('acquired')"
    )
    with integrations._process_lock(manager.data_dir):
        process = subprocess.Popen([sys.executable, "-c", code, str(manager.data_dir), str(ready), str(acquired)])
        try:
            import time
            deadline = time.monotonic() + 10
            while not ready.exists() and time.monotonic() < deadline:
                assert process.poll() is None
                time.sleep(0.01)
            assert ready.exists()
            assert not acquired.exists()
        except BaseException:
            process.kill()
            process.wait()
            raise
    assert process.wait(timeout=10) == 0
    assert acquired.exists()


def test_browser_enable_requires_prepare(manager, registry):
    with pytest.raises(ValueError, match="Prepare"):
        manager.preview("chrome", {"enabled": True})
    assert not manager.data_dir.exists()


def test_component_version_binds_operation(manager, registry):
    preview = manager.component_preview("edge", "prepare")
    with pytest.raises(ValueError, match="stale"):
        manager.component_apply("edge", "uninstall", preview["version"])


def test_workspace_browser_migration(manager, registry, tmp_path):
    base = manager.root / "edge"
    manifest = native_host.install_native_messaging_manifest(extension_id="a" * 32,
        install_dir=base, register_windows_registry=False)
    files = {path.name: integrations.hashlib.sha256(path.read_bytes()).hexdigest()
             for path in base.iterdir()}
    manager.state_path.write_text(json.dumps({"edge": {"enabled": True, "files": files}}))
    registry["edge"] = str(manifest)
    other_workspace = tmp_path / "another"
    other_workspace.mkdir()
    other = integrations.IntegrationManager(manager.data_dir, other_workspace)
    preview = manager.migration_preview("edge")
    assert preview == other.migration_preview("edge")
    card = other.migrate("edge", preview["version"])
    assert card["prepared"] and card["configured"] and not card["enabled"]
    component(other, "edge", "uninstall")
    assert registry["edge"] == str(manifest)
