"""Chrome/Edge Native Messaging host bridging browser sidebar to Windows Named Pipe."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import struct
import sys
from typing import Any, BinaryIO

from miniguard.gateway.pipe_server import (
    PipeUnavailableError,
    call_named_pipe,
    default_pipe_name,
)

NATIVE_HOST_NAME = "com.miniguard.native_host"
EXTENSION_ORIGIN = "chrome-extension://ijpflmpiocapobminhnockomklnhaeji/"


def _fail_closed() -> dict[str, Any]:
    return {"status": "error", "message": "[MiniGuard Fail-Closed] 浏览器防护未启用或本地服务不可用，已保留草稿。"}


def _status_request(browser: str, op: str, **fields: Any) -> dict[str, Any]:
    return call_named_pipe(default_pipe_name() + "-browser-status",
                           {"op": op, "browser": browser, **fields}, timeout_ms=2000)


def _enabled_gate(gate: dict[str, Any]) -> bool:
    return (gate.get("status") == "ok" and gate.get("enabled") is True
            and gate.get("epoch") is not None and bool(gate.get("service_instance")))


def read_native_message(stdin: BinaryIO) -> dict[str, Any] | None:
    """Read one length-prefixed Chrome Native Messaging JSON payload."""
    raw_len = stdin.read(4)
    if not raw_len:
        return None
    if len(raw_len) < 4:
        raise ValueError("Truncated Native Messaging length prefix")
    msg_len = struct.unpack("<I", raw_len)[0]
    if msg_len == 0 or msg_len > 20 * 1024 * 1024:
        raise ValueError(f"Invalid Native Messaging length: {msg_len}")
    body = stdin.read(msg_len)
    if len(body) < msg_len:
        raise ValueError("Truncated Native Messaging body")
    obj = json.loads(body.decode("utf-8"))
    if not isinstance(obj, dict):
        raise ValueError("Native Messaging payload must be a JSON object")
    return obj


def write_native_message(stdout: BinaryIO, payload: dict[str, Any]) -> None:
    """Write one length-prefixed Chrome Native Messaging JSON payload."""
    encoded = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    stdout.write(struct.pack("<I", len(encoded)))
    stdout.write(encoded)
    stdout.flush()


def handle_native_request(
    payload: dict[str, Any],
    *,
    pipe_name: str | None = None,
    browser: str | None = None,
) -> dict[str, Any]:
    """Gate both sides of every engine request; an explicit pipe never bypasses policy."""
    if browser not in ("chrome", "edge"):
        return _fail_closed()
    op = payload.get("op", "inspect_web")
    if op not in ("inspect_web", "consume_web_release", "health"):
        return {"status": "error", "message": "Unsupported native operation"}
    request = {"op": op}
    if op != "health":
        request["payload"] = payload
    try:
        before = _status_request(browser, "gate_check")
        if not _enabled_gate(before):
            return _fail_closed()
        response = call_named_pipe(pipe_name or default_pipe_name(), request, timeout_ms=2000)
        after = _status_request(browser, "gate_check")
        if (not _enabled_gate(after) or before["epoch"] != after["epoch"]
                or before["service_instance"] != after["service_instance"]):
            return _fail_closed()
        return response
    except Exception:
        return _fail_closed()


def run_stdio_loop(
    stdin: BinaryIO | None = None,
    stdout: BinaryIO | None = None,
    *,
    pipe_name: str | None = None,
    browser: str | None = None,
    origin: str | None = None,
) -> None:
    """Keep presence credentials local to this port and close them on EOF."""
    in_stream = stdin or sys.stdin.buffer
    out_stream = stdout or sys.stdout.buffer
    if browser not in ("chrome", "edge") or origin != EXTENSION_ORIGIN:
        write_native_message(out_stream, _fail_closed())
        return
    presence: dict[str, Any] | None = None
    try:
        while True:
            req = read_native_message(in_stream)
            if req is None:
                break
            op = req.get("op")
            if op in ("presence_open", "ping"):
                try:
                    if op == "presence_open":
                        version = req.get("version")
                        if (presence is not None or set(req) != {"op", "version"}
                                or not isinstance(version, str) or not version or len(version) > 128):
                            raise ValueError("Invalid presence open")
                        result = _status_request(browser, "presence_open", version=version)
                        if (result.get("status") != "ok" or not result.get("connection_id")
                                or not result.get("lease") or not result.get("service_instance")):
                            raise ValueError("Presence unavailable")
                        presence = {key: result[key] for key in ("connection_id", "lease")}
                    else:
                        if presence is None or set(req) != {"op"}:
                            raise ValueError("Invalid presence ping")
                        result = _status_request(browser, "presence_ping", **presence)
                        if result.get("status") != "ok":
                            raise ValueError("Presence expired")
                    resp = {"status": "ok"}
                except Exception:
                    write_native_message(out_stream, _fail_closed())
                    break
            elif presence is not None:
                # A presence port cannot also relay draft/body requests.
                resp = _fail_closed()
            else:
                resp = handle_native_request(req, pipe_name=pipe_name, browser=browser)
            write_native_message(out_stream, resp)
    except Exception:
        # Malformed frames, broken stdout and EOF all revoke this port's lease.
        try:
            write_native_message(out_stream, _fail_closed())
        except Exception:
            pass
    finally:
        if presence is not None:
            try:
                _status_request(browser, "presence_close", **presence)
            except Exception:
                pass  # The service also expires leases after 20 seconds.


def install_native_messaging_manifest(
    *,
    extension_id: str,
    install_dir: Path | None = None,
    python_executable: str | None = None,
    register_windows_registry: bool = True,
    browser: str | None = None,
) -> Path:
    """Generate Native Messaging host launcher + manifest and register HKCU Chrome/Edge keys."""
    if browser not in (None, "chrome", "edge"):
        raise ValueError("Unsupported browser")
    ext_id = extension_id.strip()
    if not ext_id:
        raise ValueError("extension_id must be non-empty")

    base = install_dir or (
        Path(os.environ.get("LOCALAPPDATA") or str(Path.home())) / "MiniGuard" / "native_host"
    )
    base.mkdir(parents=True, exist_ok=True)
    py_exe = python_executable or sys.executable
    bat_path = base / "miniguard_native_host.bat"
    bat_content = (browser_native_host_launcher_content(browser, py_exe)
                   if browser else native_host_launcher_content(py_exe))
    bat_path.write_text(bat_content, encoding="utf-8", newline="")

    manifest_path = base / f"{NATIVE_HOST_NAME}.json"
    manifest = {
        "name": NATIVE_HOST_NAME,
        "description": "MiniGuard local redaction engine Native Messaging host",
        "path": str(bat_path),
        "type": "stdio",
        "allowed_origins": [f"chrome-extension://{ext_id}/"],
    }
    manifest_path.write_text(json.dumps(manifest, indent=2, ensure_ascii=False), encoding="utf-8")

    if register_windows_registry and sys.platform == "win32":
        import winreg

        for target in ((browser,) if browser else ("chrome", "edge")):
            reg_subkey = native_host_registry_key(target)
            with winreg.CreateKey(winreg.HKEY_CURRENT_USER, reg_subkey) as key:
                winreg.SetValueEx(key, "", 0, winreg.REG_SZ, str(manifest_path))

    return manifest_path


def native_host_launcher_content(python_executable: str | None = None) -> str:
    """The known installer template, also used for non-executing legacy validation."""
    src_root = Path(__file__).resolve().parents[2]
    return (
        "@echo off\r\n"
        f'set "PYTHONPATH={src_root};%PYTHONPATH%"\r\n'
        f'"{python_executable or sys.executable}" -m miniguard.launcher.native_host\r\n'
    )


def browser_native_host_launcher_content(browser: str, python_executable: str | None = None) -> str:
    """Bind browser identity in the installed script, forwarding Chromium's origin."""
    if browser not in ("chrome", "edge"):
        raise ValueError("Unsupported browser")
    src_root = Path(__file__).resolve().parents[2]
    return (
        "@echo off\r\n"
        f'set "PYTHONPATH={src_root};%PYTHONPATH%"\r\n'
        f'"{python_executable or sys.executable}" -m miniguard.launcher.native_host --browser {browser} %*\r\n'
    )


def set_native_host_registration(browser: str, value: str, *, expected: str | None) -> None:
    """Replace only a default registration whose value has not changed."""
    if sys.platform != "win32":
        raise ValueError("Browser Native Host registration requires Windows")
    if native_host_registration(browser) != expected:
        raise ValueError("Native host registration changed externally")
    import winreg

    with winreg.CreateKey(winreg.HKEY_CURRENT_USER, native_host_registry_key(browser)) as key:
        winreg.SetValueEx(key, "", 0, winreg.REG_SZ, value)


def native_host_registry_key(browser: str) -> str:
    """Return only the requested browser's per-user registration key."""
    vendors = {"chrome": r"Google\Chrome", "edge": r"Microsoft\Edge"}
    if browser not in vendors:
        raise ValueError("Unsupported browser")
    return rf"Software\{vendors[browser]}\NativeMessagingHosts\{NATIVE_HOST_NAME}"


def native_host_registration(browser: str) -> str | None:
    """Inspect registration without creating any keys."""
    subkey = native_host_registry_key(browser)
    if sys.platform != "win32":
        return None
    import winreg

    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, subkey) as key:
            return str(winreg.QueryValueEx(key, "")[0])
    except FileNotFoundError:
        return None


def remove_native_host_registration(browser: str, manifest_path: Path) -> None:
    """Remove our registration only if it still points at our manifest."""
    current = native_host_registration(browser)
    if current is None:
        return
    if current != str(manifest_path):
        raise ValueError("Native host registration changed externally")
    import winreg

    # Delete only the default value; preserve unrelated values/subkeys.
    with winreg.OpenKey(winreg.HKEY_CURRENT_USER, native_host_registry_key(browser),
                        0, winreg.KEY_SET_VALUE) as key:
        winreg.DeleteValue(key, "")


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--browser", choices=("chrome", "edge"))
    parser.add_argument("origin", nargs="?")
    # Chromium on Windows may append --parent-window=<handle>.
    parser.add_argument("--parent-window")
    args = parser.parse_args()
    run_stdio_loop(browser=args.browser, origin=args.origin)


if __name__ == "__main__":
    main()
