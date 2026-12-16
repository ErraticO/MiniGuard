"""Preview-bound integration changes and safe browser preparation; no coverage claims."""
from __future__ import annotations

import asyncio
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import time
from dataclasses import asdict
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import threading
from typing import Any

from miniguard.launcher.native_host import (
    NATIVE_HOST_NAME,
    install_native_messaging_manifest,
    native_host_registration,
    native_host_launcher_content,
    remove_native_host_registration,
    set_native_host_registration,
)

_CLIENTS = ("codex", "claude", "cursor", "chrome", "edge")
_LOCK = threading.RLock()
_LOCK_DEPTH = threading.local()


@contextmanager
def _process_lock(data_dir: Path):
    """Serialize nested manager transactions across processes without writing data_dir."""
    with _LOCK:
        key = _digest(str(data_dir))
        active = getattr(_LOCK_DEPTH, "active", set())
        _LOCK_DEPTH.active = active
        if key in active:
            yield
            return
        directory = Path(tempfile.gettempdir()) / "miniguard-integration-locks"
        directory.mkdir(exist_ok=True)
        with (directory / (key + ".lock")).open("a+b") as stream:
            if os.name == "nt":
                import msvcrt
                if stream.tell() == 0:
                    stream.write(b"0")
                    stream.flush()
                while True:
                    try:
                        stream.seek(0)
                        msvcrt.locking(stream.fileno(), msvcrt.LK_NBLCK, 1)
                        break
                    except OSError:
                        time.sleep(0.05)
            else:
                import fcntl
                fcntl.flock(stream, fcntl.LOCK_EX)
            active.add(key)
            try:
                yield
            finally:
                active.remove(key)
                if os.name == "nt":
                    stream.seek(0)
                    msvcrt.locking(stream.fileno(), msvcrt.LK_UNLCK, 1)
                else:
                    fcntl.flock(stream, fcntl.LOCK_UN)


def _atomic_write(path: Path, content: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temporary = tempfile.mkstemp(dir=path.parent, prefix=".miniguard-")
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(content)
        os.replace(temporary, path)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def _json_bytes(value: Any) -> bytes:
    return (json.dumps(value, ensure_ascii=False, indent=2) + "\n").encode("utf-8")


def _digest(value: Any) -> str:
    return hashlib.sha256(json.dumps(value, sort_keys=True).encode()).hexdigest()


class IntegrationManager:
    """Manage integrations within one confirmed project workspace.

    options: {"enabled": bool}.
    Mutations use preview versions; startup may safely prepare browser components.
    launch accepts no executable, arguments, environment or working directory.
    """

    def __init__(self, data_dir: Path, workspace: Path):
        self.data_dir = Path(data_dir).resolve()
        self.workspace = Path(workspace).resolve(strict=True)
        if not self.workspace.is_dir():
            raise ValueError("workspace must be an existing directory")
        # Separate ownership records for separate explicitly confirmed projects.
        self.root = self.data_dir / "integrations" / _digest(str(self.workspace))[:20]
        self.state_path = self.root / "state.json"
        self.browser_root = self.data_dir / "browser_integrations"
        self.browser_state_path = self.browser_root / "state.json"

    def _state(self) -> dict:
        state = {}
        for path in (self.state_path, self.browser_state_path):
            if not path.exists():
                continue
            value = json.loads(path.read_text(encoding="utf-8"))
            if not isinstance(value, dict):
                raise ValueError("Invalid integration ownership state")
            clients = ("chrome", "edge") if path == self.browser_state_path else ("cursor", "codex", "claude")
            state.update({key: val for key, val in value.items() if key in clients})
        return state

    def _state_file(self, client_id: str) -> Path:
        return self.browser_state_path if client_id in ("chrome", "edge") else self.state_path

    def _write_state(self, client_id: str, state: dict) -> None:
        browser = client_id in ("chrome", "edge")
        document = {key: value for key, value in state.items()
                    if (key in ("chrome", "edge")) == browser}
        # Preserve old workspace ownership until its explicit browser migration.
        if not browser and self.state_path.exists():
            previous = json.loads(self.state_path.read_text(encoding="utf-8"))
            document.update({key: value for key, value in previous.items() if key in ("chrome", "edge")})
        _atomic_write(self._state_file(client_id), _json_bytes(document))

    def _client(self, client_id: str) -> None:
        if client_id not in _CLIENTS:
            raise ValueError("Unsupported client_id")
        if self.workspace.resolve(strict=True) != self.workspace:
            raise ValueError("Confirmed workspace changed")

    def _options(self, client_id: str, options: dict) -> dict:
        self._client(client_id)
        if not isinstance(options, dict) or set(options) != {"enabled"}:
            raise ValueError("Unsupported integration options")
        if type(options.get("enabled")) is not bool:
            raise ValueError("enabled must be a boolean")
        return {"enabled": options["enabled"]}

    def _hook_path(self) -> Path:
        path = self.workspace / ".cursor" / "hooks.json"
        if not path.resolve().is_relative_to(self.workspace):
            raise ValueError("Cursor configuration escapes confirmed workspace")
        if path.is_symlink() or path.parent.is_symlink():
            raise ValueError("Symlinked Cursor configuration is not managed")
        return path

    def _hook_document(self) -> dict:
        path = self._hook_path()
        value = json.loads(path.read_text(encoding="utf-8")) if path.exists() else {}
        if not isinstance(value, dict) or not isinstance(value.get("hooks", {}), dict):
            raise ValueError("Invalid Cursor hooks.json")
        hooks = value.get("hooks", {}).get("beforeSubmitPrompt", [])
        if not isinstance(hooks, list):
            raise ValueError("Invalid Cursor beforeSubmitPrompt hooks")
        return value

    def _browser_dir(self, client_id: str) -> Path:
        return self.browser_root / client_id

    def _legacy_snapshot(self, client_id: str, *, require_registration: bool = True) -> dict | None:
        """Recognize only our old shared directory, without executing its launcher."""
        registration = native_host_registration(client_id) if require_registration else None
        base = self.data_dir / "native_host"
        if registration:
            registered = Path(registration)
            workspace_base = registered.parent
            if (registered.name == f"{NATIVE_HOST_NAME}.json"
                    and workspace_base.name == client_id
                    and workspace_base.parent.parent == self.data_dir / "integrations"
                    and re.fullmatch(r"[0-9a-f]{20}", workspace_base.parent.name)):
                base = workspace_base
        elif not require_registration:
            owned = self._state().get(client_id, {})
            previous = owned.get("migration", {}).get("registration")
            if previous:
                base = Path(previous).parent
        manifest = base / f"{NATIVE_HOST_NAME}.json"
        script = base / "miniguard_native_host.bat"
        if require_registration and native_host_registration(client_id) != str(manifest):
            return None
        if any(path.is_symlink() or path.resolve() != path for path in (base, manifest, script)):
            return None
        try:
            raw_manifest, raw_script = manifest.read_bytes(), script.read_bytes()
            document = json.loads(raw_manifest)
            origins = document.get("allowed_origins")
            if (document.get("name") != NATIVE_HOST_NAME or document.get("type") != "stdio"
                    or document.get("path") != str(script) or not isinstance(origins, list)
                    or not origins or any(not isinstance(origin, str) or not re.fullmatch(
                        r"chrome-extension://[a-p]{32}/", origin) for origin in origins)):
                return None
            # Universal newline conversion matches the historical Windows write_text output.
            launcher = raw_script.decode("utf-8").replace("\r\r\n", "\n").replace("\r\n", "\n")
            expected = native_host_launcher_content().replace("\r\n", "\n")
            historical = f'@echo off\n"{sys.executable}" -m miniguard native-host\n'
            if launcher not in (expected, historical):
                return None
            if base != self.data_dir / "native_host":
                old_state = json.loads((base.parent / "state.json").read_text(encoding="utf-8"))
                owned = old_state.get(client_id, {})
                files = {manifest.name: hashlib.sha256(raw_manifest).hexdigest(),
                         script.name: hashlib.sha256(raw_script).hexdigest()}
                if not (owned.get("enabled") or owned.get("prepared")) or owned.get("files") != files:
                    return None
            return {"registration": str(manifest), "manifest_sha256": hashlib.sha256(raw_manifest).hexdigest(),
                    "script_sha256": hashlib.sha256(raw_script).hexdigest()}
        except (OSError, ValueError, AttributeError, UnicodeError):
            return None

    def _browser_conflict(self, client_id: str, state: dict) -> tuple[str | None, str | None]:
        owned = state.get(client_id, {})
        manifest = str(self._browser_dir(client_id) / f"{NATIVE_HOST_NAME}.json")
        peer = "edge" if client_id == "chrome" else "chrome"
        if native_host_registration(peer) == manifest:
            return "shared_dependency", "其他浏览器依赖此管理组件，必须先解除共享依赖。"
        try:
            self._check_ownership(client_id, state)
        except (ValueError, OSError):
            if owned.get("enabled") or owned.get("prepared"):
                return "managed_modified", "管理组件已被外部修改，请手动核对，不会自动覆盖。"
            base = self._browser_dir(client_id)
            if (not base.is_symlink() and base.resolve() == base
                    and not any(self._snapshot(client_id)["files"].values())
                    and self._legacy_snapshot(client_id) is not None):
                return "legacy_migratable", "检测到已知旧版本本地组件，可预览并确认安全迁移。"
            return "unknown_registration", "现有本地组件无法确认归属，不会自动覆盖或迁移。"
        return None, None

    def migration_preview(self, client_id: str) -> dict:
        with _process_lock(self.data_dir):
            self._client(client_id)
            current = native_host_registration(client_id) if client_id in ("chrome", "edge") else None
            code, message = "not_applicable", "此接入没有可迁移的旧版本组件。"
            legacy = None
            if client_id in ("chrome", "edge"):
                code, message = self._browser_conflict(client_id, self._state())
                code, message = code or "not_applicable", message or "此接入没有可迁移的旧版本组件。"
                if code == "legacy_migratable":
                    legacy = self._legacy_snapshot(client_id)
                if sys.platform != "win32":
                    code, message = "windows_required", "本地组件迁移仅支持 Windows。"
            can_migrate = code == "legacy_migratable" and legacy is not None
            return {"client_id": client_id, "version": _digest({"client_id": client_id,
                    "snapshot": self._snapshot(client_id), "legacy": legacy, "reason_code": code}),
                    "changes": ["备份旧组件和注册值，仅将当前浏览器改为独立组件；保留旧文件。",
                                "仅准备本地组件，不启用防护；仍需检测扩展并确认启用。"] if can_migrate else [],
                    "warnings": [self._scope(client_id), "其他浏览器的注册和旧组件文件保持不变。"],
                    "current_registration": current, "can_migrate": can_migrate,
                    "reason_code": code, "message": message}

    def migrate(self, client_id: str, version: str) -> dict:
        with _process_lock(self.data_dir):
            preview = self.migration_preview(client_id)
            if not isinstance(version, str) or version != preview["version"]:
                raise ValueError("Preview version is stale; preview and confirm again")
            if not preview["can_migrate"]:
                raise ValueError(preview["reason_code"])
            from miniguard.management.browser_extension import EXTENSION_ID

            base = self._browser_dir(client_id)
            old_base = Path(preview["current_registration"]).parent
            backup = self.browser_root / (client_id + "-migration-backup")
            paths = [self.browser_state_path, base / f"{NATIVE_HOST_NAME}.json",
                     base / "miniguard_native_host.bat", backup / "manifest.json",
                     backup / "launcher.bat", backup / "metadata.json"]
            if any(path.is_symlink() or path.resolve() != path for path in paths):
                raise ValueError("Symlinked migration files are not managed")
            originals = {path: path.read_bytes() if path.exists() else None for path in paths}
            legacy = self._legacy_snapshot(client_id)
            peer_registration = self._snapshot(client_id)["peer_registration"]
            old_registration = preview["current_registration"]
            target = str(base / f"{NATIVE_HOST_NAME}.json")
            state = self._state()
            try:
                _atomic_write(backup / "manifest.json", (old_base / f"{NATIVE_HOST_NAME}.json").read_bytes())
                _atomic_write(backup / "launcher.bat", (old_base / "miniguard_native_host.bat").read_bytes())
                _atomic_write(backup / "metadata.json", _json_bytes({"client_id": client_id,
                    "registration": old_registration, "legacy": legacy,
                    "peer_registration": self._snapshot(client_id)["peer_registration"]}))
                # Recheck files, ownership and both registrations immediately before mutation.
                if self.migration_preview(client_id)["version"] != version:
                    raise ValueError("Preview version is stale; preview and confirm again")
                install_native_messaging_manifest(extension_id=EXTENSION_ID, install_dir=base,
                                                  browser=client_id, register_windows_registry=False)
                if (self._legacy_snapshot(client_id) != legacy or
                        self._snapshot(client_id)["peer_registration"] != peer_registration):
                    raise ValueError("Legacy Native Host changed externally")
                set_native_host_registration(client_id, target, expected=old_registration)
                state[client_id] = {"enabled": False, "prepared": True, "gate_revision": 0, "extension_id": EXTENSION_ID,
                    "files": self._snapshot(client_id)["files"],
                    "migration": {"registration": old_registration, "legacy": legacy,
                                  "backup": str(backup)}}
                self._write_state(client_id, state)
            except Exception:
                if native_host_registration(client_id) == target:
                    set_native_host_registration(client_id, old_registration, expected=target)
                for path, original in originals.items():
                    if original is None:
                        path.unlink(missing_ok=True)
                    elif not path.exists() or path.read_bytes() != original:
                        _atomic_write(path, original)
                raise
            return next(item for item in self.list() if item["client_id"] == client_id)

    def _snapshot(self, client_id: str) -> dict:
        browser = client_id in ("chrome", "edge")
        snapshot = {"state": {key: value for key, value in self._state().items()
                              if (key in ("chrome", "edge")) == browser}}
        if not browser:
            snapshot["workspace"] = str(self.workspace)
        if client_id == "cursor":
            path = self._hook_path()
            snapshot["hooks"] = hashlib.sha256(path.read_bytes()).hexdigest() if path.exists() else None
        elif client_id in ("chrome", "edge"):
            base = self._browser_dir(client_id)
            snapshot["files"] = {
                name: hashlib.sha256((base / name).read_bytes()).hexdigest()
                if (base / name).exists() else None
                for name in (f"{NATIVE_HOST_NAME}.json", "miniguard_native_host.bat")
            }
            snapshot["registration"] = native_host_registration(client_id)
            peer = "edge" if client_id == "chrome" else "chrome"
            snapshot["peer_registration"] = native_host_registration(peer)
        return snapshot

    def _check_ownership(self, client_id: str, state: dict) -> None:
        owned = state.get(client_id, {})
        if client_id == "cursor":
            document = self._hook_document()
            entries = document.get("hooks", {}).get("beforeSubmitPrompt", [])
            entry = owned.get("entry")
            if entry is not None and entries.count(entry) != 1:
                raise ValueError("Managed Cursor hook changed externally; manual resolution required")
        elif client_id in ("chrome", "edge"):
            snapshot = self._snapshot(client_id)
            manifest = str(self._browser_dir(client_id) / f"{NATIVE_HOST_NAME}.json")
            registration = snapshot["registration"]
            if snapshot["peer_registration"] == manifest:
                raise ValueError("Other browser depends on this Native Host; resolve registration before cleanup")
            if owned.get("enabled") or owned.get("prepared"):
                base = self._browser_dir(client_id)
                if (base.is_symlink() or base.resolve() != base or
                        any((base / name).is_symlink() for name in snapshot["files"])):
                    raise ValueError("Managed Native Host changed externally; manual resolution required")
                if snapshot["files"] != owned.get("files") or registration not in (None, manifest):
                    raise ValueError("Managed Native Host changed externally; manual resolution required")
            elif registration is not None or any(snapshot["files"].values()):
                raise ValueError("Existing Native Host is not owned by this manager")

    @staticmethod
    def _detected(client_id: str) -> bool:
        if client_id in ("chrome", "edge") and sys.platform == "win32":
            relative = (Path("Google/Chrome/Application/chrome.exe") if client_id == "chrome"
                        else Path("Microsoft/Edge/Application/msedge.exe"))
            for variable in ("PROGRAMFILES", "PROGRAMFILES(X86)", "LOCALAPPDATA"):
                directory = os.environ.get(variable)
                if directory and (Path(directory) / relative).is_file():
                    return True
            return shutil.which("chrome" if client_id == "chrome" else "msedge") is not None
        return shutil.which(client_id) is not None

    def list(self) -> list[dict]:
        with _process_lock(self.data_dir):
            state = self._state()
            result = []
            for client_id in _CLIENTS:
                self._client(client_id)
                enabled = bool(state.get(client_id, {}).get("enabled"))
                conflict = None
                conflict_code = None
                if client_id in ("chrome", "edge"):
                    conflict_code, conflict = self._browser_conflict(client_id, state)
                else:
                    try:
                        self._check_ownership(client_id, state)
                    except ValueError:
                        conflict_code, conflict = "managed_modified", "管理配置已被外部修改，请手动核对。"
                configured = bool(enabled or state.get(client_id, {}).get("prepared")) and not conflict
                if client_id in ("chrome", "edge") and configured:
                    configured = native_host_registration(client_id) == str(
                        self._browser_dir(client_id) / f"{NATIVE_HOST_NAME}.json")
                status = "conflict" if conflict else (
                    "protected_launch_available" if configured and client_id in ("codex", "claude")
                    else "pending_manual_extension" if configured and client_id in ("chrome", "edge")
                    else "configured_unverified" if configured else "not_configured")
                result.append({
                    "id": client_id, "name": {"codex": "Codex CLI", "claude": "Claude Code",
                    "cursor": "Cursor", "chrome": "Chrome", "edge": "Edge"}[client_id],
                    "group": "command_line" if client_id in ("codex", "claude") else
                    "editor" if client_id == "cursor" else "browser",
                    "note": "管理配置存在冲突，请检查外部修改后重试。" if conflict else "仅表示配置状态，尚未验证客户端实际保护。",
                    "client_id": client_id, "enabled": enabled,
                    "detected": self._detected(client_id), "version": "未检测",
                    "status": status, "configured": configured, "verified": False,
                    "extension_id": state.get(client_id, {}).get("extension_id"),
                    "scope": self._scope(client_id), "conflict": conflict,
                    "conflict_code": conflict_code, "conflict_message": conflict,
                    "can_migrate": conflict_code == "legacy_migratable" and sys.platform == "win32",
                    "prepared": bool(state.get(client_id, {}).get("prepared")),
                    "gate_revision": state.get(client_id, {}).get("gate_revision", 0),
                    "manual_steps": self._manual(client_id, enabled),
                })
            return result

    @staticmethod
    def _scope(client_id: str) -> str:
        if client_id in ("codex", "claude"):
            return "仅覆盖通过受保护启动创建的会话；不覆盖已有会话或正常方式启动的会话。"
        if client_id == "cursor":
            return "仅覆盖当前项目的 beforeSubmitPrompt Hook；不覆盖 Tab 补全、索引等入口。"
        return "仅覆盖支持的 ChatGPT/Claude 页面扩展侧栏；本地组件注册不代表已获得保护。"

    @staticmethod
    def _manual(client_id: str, enabled: bool) -> list[str]:
        if client_id not in ("chrome", "edge"):
            return []
        return ([f"在 {client_id} 扩展开发者模式中手动加载 MiniGuard browser-sidebar 扩展。",
                 "确认扩展 ID 一致并启动本地引擎，再通过侧栏使用合成样本验证接入。"]
                if enabled else [f"请在 {client_id} 中手动停用或移除 MiniGuard 扩展。"])


    def preview(self, client_id: str, options: dict) -> dict:
        with _process_lock(self.data_dir):
            options = self._options(client_id, options)
            state = self._state()
            self._check_ownership(client_id, state)
            if client_id in ("chrome", "edge") and options["enabled"]:
                if not state.get(client_id, {}).get("prepared"):
                    raise ValueError("Prepare browser component before enabling protection")
                if native_host_registration(client_id) != str(self._browser_dir(client_id) / f"{NATIVE_HOST_NAME}.json"):
                    raise ValueError("Native host registration changed externally")
            if client_id in ("codex", "claude"):
                changes = ["仅启用受保护启动操作，不修改客户端全局配置。"
                           if options["enabled"] else "禁用后续受保护启动，不影响正在运行的会话。"]
            elif client_id == "cursor":
                changes = ["向已确认工作区的 .cursor/hooks.json 合并 MiniGuard Hook，保留原有项。"
                           if options["enabled"] else "仅移除已确认工作区 .cursor/hooks.json 中由 MiniGuard 管理的 Hook。"]
            else:
                changes = ["启用浏览器防护 gate；保留本地组件。" if options["enabled"]
                           else "关闭浏览器防护 gate；不移除本地组件或注册。"]
            return {"client_id": client_id, "options": options,
                    "version": _digest({"client_id": client_id, "options": options,
                                        "snapshot": self._snapshot(client_id)}),
                    "changes": changes, "warnings": [self._scope(client_id),
                    "配置成功和引擎合成自检通过均不等于客户端实际受到保护。"],
                    "manual_steps": self._manual(client_id, options["enabled"])}

    def apply(self, client_id: str, options: dict, version: str) -> dict:
        with _process_lock(self.data_dir):
            preview = self.preview(client_id, options)
            if not isinstance(version, str) or version != preview["version"]:
                raise ValueError("Preview version is stale; preview and confirm again")
            options = preview["options"]
            state = self._state()
            paths = [self._state_file(client_id)]
            previous = dict(state.get(client_id, {}))
            registration = None
            if client_id == "cursor":
                paths.append(self._hook_path())
            elif client_id in ("chrome", "edge"):
                paths.extend(self._browser_dir(client_id) / name for name in
                             (f"{NATIVE_HOST_NAME}.json", "miniguard_native_host.bat"))
                registration = native_host_registration(client_id)
            originals = {path: path.read_bytes() if path.exists() else None for path in paths}
            try:
                if client_id == "cursor":
                    self._apply_cursor(state, options["enabled"])
                elif client_id in ("chrome", "edge"):
                    self._apply_browser(client_id, state, options)
                else:
                    state[client_id] = options
                self._write_state(client_id, state)
            except Exception as failure:
                try:
                    if client_id in ("chrome", "edge"):
                        if registration is None:
                            remove_native_host_registration(client_id,
                                self._browser_dir(client_id) / f"{NATIVE_HOST_NAME}.json")
                        elif native_host_registration(client_id) != registration:
                            current = native_host_registration(client_id)
                            expected_after = previous.get("migration", {}).get("registration")
                            if current not in (None, expected_after):
                                raise ValueError("Native host registration changed externally during rollback")
                            set_native_host_registration(client_id, registration, expected=current)
                    for path, original in originals.items():
                        current = path.read_bytes() if path.exists() else None
                        if current == original:
                            continue
                        if original is None:
                            path.unlink(missing_ok=True)
                        else:
                            _atomic_write(path, original)
                except Exception as rollback_failure:
                    raise RuntimeError("Integration apply failed and rollback was incomplete; manual resolution required") from rollback_failure
                raise failure
            return next(item for item in self.list() if item["client_id"] == client_id)

    def _apply_cursor(self, state: dict, enabled: bool) -> None:
        document = self._hook_document()
        path = self._hook_path()
        owned = state.get("cursor", {})
        entry = owned.get("entry")
        if enabled and not entry:
            # No shell arguments derived from the API; Python path is local and fixed.
            command = subprocess.list2cmdline([sys.executable, "-m", "miniguard", "cursor-hook"])
            if any(char in sys.executable for char in '%!\r\n&|<>^'):
                raise ValueError("Python executable cannot be represented safely in a Cursor hook")
            entry = {"command": command}
            entries = document.setdefault("hooks", {}).setdefault("beforeSubmitPrompt", [])
            if entry in entries:
                raise ValueError("Matching Cursor hook already exists without management ownership")
            original = path.read_bytes() if path.exists() else None
            if original is not None:
                _atomic_write(self.root / "cursor-hooks.backup.json", original)
            entries.append(entry)
            document.setdefault("version", 1)
            _atomic_write(path, _json_bytes(document))
            state["cursor"] = {"enabled": True, "entry": entry,
                               "created_file": original is None,
                               "created_event": "beforeSubmitPrompt" not in
                               (json.loads(original).get("hooks", {}) if original else {}),
                               "created_hooks": "hooks" not in (json.loads(original) if original else {}),
                               "created_version": "version" not in (json.loads(original) if original else {})}
        elif not enabled and entry:
            document["hooks"]["beforeSubmitPrompt"].remove(entry)
            if owned.get("created_event") and not document["hooks"]["beforeSubmitPrompt"]:
                del document["hooks"]["beforeSubmitPrompt"]
            if owned.get("created_hooks") and not document["hooks"]:
                del document["hooks"]
            if owned.get("created_version") and document.get("version") == 1:
                del document["version"]
            if owned.get("created_file") and not document:
                path.unlink()
            else:
                _atomic_write(path, _json_bytes(document))
            state["cursor"] = {"enabled": False}
        elif not enabled:
            state["cursor"] = {"enabled": False}

    def _apply_browser(self, client_id: str, state: dict, options: dict) -> None:
        owned = state.get(client_id, {})
        revision = owned.get("gate_revision", 0) + int(bool(owned.get("enabled")) != options["enabled"])
        state[client_id] = {**owned, "enabled": options["enabled"], "gate_revision": revision}

    def ensure_browser_components(self) -> list[dict]:
        """Prepare detected browsers independently, without enabling protection."""
        return [self.ensure_browser_component(client_id) for client_id in ("chrome", "edge")]

    def ensure_browser_component(self, client_id: str) -> dict:
        """Idempotent startup preparation using the existing locked transactions.

        Known legacy components are backed up and migrated; unknown ownership is
        reported without modification. Errors use fixed codes, never exception text.
        """
        if client_id not in ("chrome", "edge"):
            raise ValueError("Unsupported browser component operation")
        result = {"client_id": client_id, "status": "skipped", "reason_code": "not_detected",
                  "configured": False, "prepared": False, "enabled": False, "verified": False}
        try:
            with _process_lock(self.data_dir):
                if sys.platform != "win32":
                    return {**result, "reason_code": "windows_required"}
                if not self._detected(client_id):
                    return result
                self._client(client_id)
                state = self._state()
                owned = state.get(client_id, {})
                result.update(prepared=bool(owned.get("prepared")), enabled=bool(owned.get("enabled")))
                conflict, _ = self._browser_conflict(client_id, state)
                if conflict == "legacy_migratable":
                    preview = self.migration_preview(client_id)
                    if not preview["can_migrate"]:
                        return {**result, "status": "conflict", "reason_code": preview["reason_code"]}
                    card = self.migrate(client_id, preview["version"])
                    reason = "migrated"
                elif conflict:
                    return {**result, "status": "conflict", "reason_code": conflict}
                elif ((owned.get("enabled") or owned.get("prepared"))
                      and native_host_registration(client_id) == str(
                          self._browser_dir(client_id) / f"{NATIVE_HOST_NAME}.json")):
                    return {**result, "configured": True, "status": "ready", "reason_code": "ready"}
                else:
                    preview = self.component_preview(client_id, "prepare")
                    card = self.component_apply(client_id, "prepare", preview["version"])
                    reason = "prepared"
                return {**result, "status": reason, "reason_code": reason,
                        "configured": card["configured"], "prepared": card["prepared"],
                        "enabled": card["enabled"]}
        except Exception:
            # Startup is best effort per browser; do not leak local paths or raw errors.
            return {**result, "status": "error", "reason_code": "preparation_failed"}

    def component_preview(self, client_id: str, operation: str) -> dict:
        with _process_lock(self.data_dir):
            self._client(client_id)
            if client_id not in ("chrome", "edge") or operation not in ("prepare", "uninstall"):
                raise ValueError("Unsupported browser component operation")
            if sys.platform != "win32":
                raise ValueError("Browser Native Host registration requires Windows")
            self._check_ownership(client_id, self._state())
            return {"client_id": client_id, "operation": operation,
                    "version": _digest({"client_id": client_id, "operation": operation,
                                        "snapshot": self._snapshot(client_id)}),
                    "changes": ["准备浏览器专用本地组件，关闭防护 gate。" if operation == "prepare"
                                else "卸载独立本地组件；迁移组件恢复原注册。"],
                    "warnings": [self._scope(client_id)], "verified": False}

    def component_apply(self, client_id: str, operation: str, version: str) -> dict:
        with _process_lock(self.data_dir):
            preview = self.component_preview(client_id, operation)
            if not isinstance(version, str) or version != preview["version"]:
                raise ValueError("Preview version is stale; preview and confirm again")
            state = self._state()
            base = self._browser_dir(client_id)
            paths = [self.browser_state_path, base / f"{NATIVE_HOST_NAME}.json",
                     base / "miniguard_native_host.bat"]
            if any(path.is_symlink() or path.resolve() != path for path in paths):
                raise ValueError("Symlinked component files are not managed")
            originals = {path: path.read_bytes() if path.exists() else None for path in paths}
            registration = native_host_registration(client_id)
            owned = state.get(client_id, {})
            target = str(base / f"{NATIVE_HOST_NAME}.json")
            try:
                if operation == "prepare":
                    from miniguard.management.browser_extension import EXTENSION_ID
                    install_native_messaging_manifest(extension_id=EXTENSION_ID, install_dir=base,
                                                      browser=client_id, register_windows_registry=False)
                    set_native_host_registration(client_id, target, expected=registration)
                    state[client_id] = {**owned, "enabled": False, "prepared": True,
                        "extension_id": EXTENSION_ID, "files": self._snapshot(client_id)["files"],
                        "gate_revision": owned.get("gate_revision", 0) + int(bool(owned.get("enabled")))}
                else:
                    self._uninstall_browser(client_id, state)
                self._write_state(client_id, state)
            except Exception:
                try:
                    current = native_host_registration(client_id)
                    if current != registration:
                        restored = owned.get("migration", {}).get("registration")
                        if current not in (None, target, restored):
                            raise ValueError("Native host registration changed externally during rollback")
                        if registration is None:
                            remove_native_host_registration(client_id, target)
                        else:
                            set_native_host_registration(client_id, registration, expected=current)
                    for path, original in originals.items():
                        if original is None:
                            path.unlink(missing_ok=True)
                        elif not path.exists() or path.read_bytes() != original:
                            _atomic_write(path, original)
                except Exception as failure:
                    raise RuntimeError("Component rollback incomplete; manual resolution required") from failure
                raise
            return next(item for item in self.list() if item["client_id"] == client_id)

    def _uninstall_browser(self, client_id: str, state: dict) -> None:
        base = self._browser_dir(client_id)
        manifest = base / f"{NATIVE_HOST_NAME}.json"
        owned = state.get(client_id, {})
        migration = owned.get("migration")
        if owned.get("enabled") or owned.get("prepared"):
            if migration:
                if self._legacy_snapshot(client_id, require_registration=False) != migration["legacy"]:
                    raise ValueError("Legacy Native Host changed externally; cannot restore registration")
                # Do not resurrect a registration removed or changed outside this manager.
                if native_host_registration(client_id) != str(manifest):
                    raise ValueError("Native host registration changed externally")
                set_native_host_registration(client_id, migration["registration"], expected=str(manifest))
            else:
                remove_native_host_registration(client_id, manifest)
            # Browser-specific directories prevent breaking the other browser's host.
            for name in state[client_id]["files"]:
                (base / name).unlink()
            state[client_id] = {"enabled": False, "prepared": False,
                                "gate_revision": owned.get("gate_revision", 0) + int(bool(owned.get("enabled")))}
        else:
            state[client_id] = {"enabled": False, "prepared": False,
                                "gate_revision": owned.get("gate_revision", 0) + int(bool(owned.get("enabled")))}

    def doctor(self) -> dict:
        """Run synthetic loopback checks, never treating them as client evidence."""
        from miniguard.launcher.doctor import run_doctor_checks

        # API handlers may themselves run in an asyncio event loop.
        with ThreadPoolExecutor(max_workers=1) as executor:
            report = executor.submit(lambda: asyncio.run(run_doctor_checks())).result()
        return {**asdict(report), "all_passed": report.all_passed,
                "verified": False, "scope": "仅进行本地回环引擎合成自检，不验证客户端实际保护。"}

    def _resolved_client(self, client_id: str) -> str:
        # Windows executable lookup normally searches cwd even with an explicit
        # PATH. Search trusted absolute PATH entries one by one instead.
        for directory in os.get_exec_path():
            base = Path(directory)
            if not base.is_absolute() or not base.exists():
                continue
            base = base.resolve()
            if base.is_relative_to(self.workspace):
                continue
            for suffix in (".exe", ".cmd", ".bat"):
                candidate = base / (client_id + suffix)
                if candidate.is_file():
                    resolved = candidate.resolve()
                    if resolved.is_relative_to(self.workspace):
                        continue
                    if resolved.stem.lower() != client_id or resolved.suffix.lower() not in (".exe", ".cmd", ".bat"):
                        continue
                    # cmd wrappers receive no user arguments; refuse shell metacharacters
                    # even in fixed installation paths rather than constructing a shell.
                    if any(char in str(resolved) for char in '%!\r\n&|<>^'):
                        continue
                    return str(resolved)
        raise ValueError("Client executable not detected on an absolute PATH outside the workspace")

    def launch(self, client_id: str, *, block_report_url: str | None = None,
               block_report_token: str | None = None, skip_preflight: bool = False) -> dict:
        with _process_lock(self.data_dir):
            self._client(client_id)
            if client_id not in ("codex", "claude"):
                raise ValueError("Protected launch supports Codex and Claude only")
            if not self._state().get(client_id, {}).get("enabled"):
                raise ValueError("Enable protected launch after preview confirmation first")
            if sys.platform != "win32":
                raise ValueError("Protected new-terminal launch currently requires Windows")
            executable = self._resolved_client(client_id)
            env = os.environ.copy()
            # Never inherit an unrelated management capability into a new launch.
            env.pop("MINIGUARD_BLOCK_REPORT_URL", None)
            env.pop("MINIGUARD_BLOCK_REPORT_TOKEN", None)
            if (block_report_url is None) != (block_report_token is None):
                raise ValueError("Both block reporting capability fields are required")
            if block_report_url is not None:
                env["MINIGUARD_BLOCK_REPORT_URL"] = block_report_url
                env["MINIGUARD_BLOCK_REPORT_TOKEN"] = block_report_token
            command = [sys.executable, "-m", "miniguard", "run", "--workspace", str(self.workspace)]
            if skip_preflight:
                command.append("--skip-preflight")
            process = subprocess.Popen(
                [*command, "--", executable],
                cwd=str(self.workspace), shell=False, env=env,
                creationflags=subprocess.CREATE_NEW_CONSOLE,
            )
            return {"client_id": client_id, "status": "launch_requested", "pid": process.pid,
                    "verified": False, "scope": self._scope(client_id)}
