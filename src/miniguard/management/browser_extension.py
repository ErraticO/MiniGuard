"""Fixed development identity and authenticated, short-lived extension presence."""
from __future__ import annotations

import hashlib
from importlib.resources import files
import json
from pathlib import Path
import secrets
import time
import threading
from dataclasses import dataclass
from typing import Callable

EXTENSION_ID = "ijpflmpiocapobminhnockomklnhaeji"
EXTENSION_ORIGIN = "chrome-extension://" + EXTENSION_ID


PING_INTERVAL = 5
LEASE_SECONDS = 20


def validate_browser(browser: str) -> None:
    if browser not in ("chrome", "edge"):
        raise ValueError("Unknown browser")


@dataclass
class _Connection:
    browser: str
    version: str
    lease: str
    expires: float


class ExtensionPresence:
    """Process-local leases shared by all management sessions, not software attestation."""

    def __init__(self, *, clock: Callable[[], float] = time.monotonic):
        self._clock = clock
        self._lock = threading.RLock()
        self._connections: dict[str, _Connection] = {}

    def _expire(self) -> None:
        now = self._clock()
        self._connections = {key: value for key, value in self._connections.items()
                             if value.expires > now}

    def open(self, browser: str, version: str) -> dict:
        validate_browser(browser)
        if not isinstance(version, str) or not version or len(version) > 32 or any(c not in "0123456789." for c in version):
            raise ValueError("Invalid extension version")
        with self._lock:
            self._expire()
            if len(self._connections) >= 256:
                raise ValueError("Too many extension connections")
            connection_id, lease = secrets.token_urlsafe(24), secrets.token_urlsafe(32)
            self._connections[connection_id] = _Connection(browser, version, lease, self._clock() + LEASE_SECONDS)
            return {"connection_id": connection_id, "lease": lease,
                    "ping_interval": PING_INTERVAL, "lease_seconds": LEASE_SECONDS}

    def _authenticated(self, browser: str, connection_id: str, lease: str) -> _Connection:
        validate_browser(browser)
        self._expire()
        if not isinstance(connection_id, str) or not isinstance(lease, str):
            raise ValueError("Invalid extension lease")
        connection = self._connections.get(connection_id)
        if connection is None or connection.browser != browser or not secrets.compare_digest(connection.lease, lease):
            raise ValueError("Expired or incorrect extension lease")
        return connection

    def ping(self, browser: str, connection_id: str, lease: str) -> None:
        with self._lock:
            connection = self._authenticated(browser, connection_id, lease)
            connection.expires = self._clock() + LEASE_SECONDS

    def close(self, browser: str, connection_id: str, lease: str) -> None:
        with self._lock:
            self._authenticated(browser, connection_id, lease)
            del self._connections[connection_id]

    def status(self, browser: str) -> dict:
        validate_browser(browser)
        with self._lock:
            self._expire()
            connections = [value for value in self._connections.values() if value.browser == browser]
            return {"extension_ready": bool(connections),
                    "extension_version": connections[-1].version if connections else None,
                    "extension_id": EXTENSION_ID, "connection_count": len(connections)}

    def clear(self) -> None:
        with self._lock:
            self._connections.clear()


def prepare_extension(data_dir: Path, *, prefer_source: bool = True) -> Path:
    """Use this source checkout's extension; extract bundled assets only when installed."""
    if prefer_source:
        project = Path(__file__).resolve().parents[3]
        extension = project / "extensions" / "browser-sidebar"
        if (project / "pyproject.toml").is_file() and (extension / "manifest.json").is_file():
            return extension.resolve()
    source = files("miniguard.management").joinpath("browser_sidebar")
    # Fixed allowlist: never use manifest-controlled paths for resource extraction.
    names = ("manifest.json", "background.js", "content.js", "sidepanel.html", "sidepanel.js", "i18n.js")
    content = {name: source.joinpath(name).read_bytes() for name in names}
    manifest = json.loads(content["manifest.json"])
    import base64
    public = base64.b64decode(manifest["key"], validate=True)
    derived = "".join(chr(ord("a") + int(c, 16)) for c in hashlib.sha256(public).hexdigest()[:32])
    if derived != EXTENSION_ID:
        raise ValueError("Packaged extension identity mismatch")
    hasher = hashlib.sha256()
    for name, data in content.items():
        hasher.update(name.encode("utf-8") + b"\0" + len(data).to_bytes(8, "big") + data)
    digest = hasher.hexdigest()[:12]
    parent = data_dir.resolve() / "extensions"
    if parent.is_symlink():
        raise ValueError("Extension directory must not be a symbolic link")
    target = parent / ("browser-sidebar-" + digest)
    if target.is_symlink():
        raise ValueError("Prepared extension must not be a symbolic link")
    if target.exists():
        if any((target / name).is_symlink() or not (target / name).is_file() or (target / name).read_bytes() != data for name, data in content.items()):
            raise ValueError("Prepared extension was modified; do not overwrite")
        return target
    target.mkdir(parents=True)
    for name, data in content.items():
        (target / name).write_bytes(data)
    return target
