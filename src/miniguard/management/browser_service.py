"""User-scoped browser liveness and gate RPC; never transports prompt content."""
from __future__ import annotations

import json
from pathlib import Path
import secrets
import sys
import threading
import time
from typing import Callable

from miniguard.management.browser_extension import ExtensionPresence, validate_browser

MAX_RPC_BYTES = 4096
RPC_TIMEOUT = 2.0
MAX_WORKERS = 8


def default_browser_pipe_name() -> str:
    from miniguard.gateway.pipe_server import default_pipe_name
    return default_pipe_name() + "-browser-status"


class BrowserService:
    def __init__(self, data_dir: Path, gate_provider: Callable[[str], object], *, pipe_name: str | None = None):
        self.data_dir = Path(data_dir)
        self.gate_provider = gate_provider
        self.pipe_name = pipe_name or default_browser_pipe_name()
        self.supported = sys.platform == "win32"
        self.registry = ExtensionPresence()
        self.service_instance = secrets.token_urlsafe(24)
        self._gates: dict[str, tuple[bool, object, str]] = {}
        self._gate_lock = threading.RLock()
        self._lifecycle_lock = threading.Lock()
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._started = False

    def sync_gate(self, browser: str, enabled: bool, revision: object = None) -> dict:
        validate_browser(browser)
        if not isinstance(enabled, bool):
            raise ValueError("enabled must be a boolean")
        # Copy and canonicalize the fingerprint so mutable provider values cannot alter history.
        fingerprint = json.dumps(revision, sort_keys=True, allow_nan=False)
        with self._gate_lock:
            old = self._gates.get(browser)
            if old is None or old[:2] != (enabled, fingerprint):
                self._gates[browser] = (enabled, fingerprint, secrets.token_urlsafe(24))
            return {"enabled": enabled, "epoch": self._gates[browser][2],
                    "service_instance": self.service_instance}

    def gate_check(self, browser: str) -> dict:
        validate_browser(browser)
        with self._gate_lock:
            try:
                gate = self.gate_provider(browser)
                if isinstance(gate, bool):
                    return self.sync_gate(browser, gate)
                if isinstance(gate, dict) and isinstance(gate.get("enabled"), bool):
                    return self.sync_gate(browser, gate["enabled"], gate.get("revision"))
                raise ValueError("Invalid browser gate provider result")
            except Exception:
                # Fail closed, also invalidate an earlier enabled epoch.
                return self.sync_gate(browser, False, "provider-unavailable")

    def status(self, browser: str) -> dict:
        return {**self.registry.status(browser), "supported": self.supported,
                "service_instance": self.service_instance}

    def dispatch(self, request: dict) -> dict:
        try:
            if not isinstance(request, dict):
                raise ValueError("Expected an object")
            op = request.get("op")
            fields = {"presence_open": {"op", "browser", "version"},
                      "presence_ping": {"op", "browser", "connection_id", "lease"},
                      "presence_close": {"op", "browser", "connection_id", "lease"},
                      "gate_check": {"op", "browser"}}
            if not isinstance(op, str) or op not in fields or set(request) != fields[op]:
                raise ValueError("Invalid browser state request fields")
            browser = request["browser"]
            validate_browser(browser)
            if op == "presence_open":
                result = self.registry.open(browser, request["version"])
            elif op == "gate_check":
                result = self.gate_check(browser)
            else:
                method = self.registry.ping if op == "presence_ping" else self.registry.close
                method(browser, request["connection_id"], request["lease"])
                result = {}
            return {"status": "ok", **result, "service_instance": self.service_instance}
        except (ValueError, TypeError):
            return {"status": "error", "message": "Invalid or expired browser state request",
                    "service_instance": self.service_instance}

    def start(self) -> None:
        with self._lifecycle_lock:
            if self._started:
                return
            self._stop.clear()
            self.service_instance = secrets.token_urlsafe(24)
            self.registry.clear()
            with self._gate_lock:
                self._gates.clear()
            if not self.supported:
                self._started = True
                return
            # Create the exclusive first instance synchronously: never claim success on collision.
            pipe = self._create_pipe(first=True)
            self._thread = threading.Thread(target=self._serve, args=(pipe,), daemon=True)
            self._thread.start()
            self._started = True

    def stop(self) -> None:
        with self._lifecycle_lock:
            self._stop.set()
            if self._thread is not None:
                self._thread.join(timeout=RPC_TIMEOUT + 2)
                if self._thread.is_alive():
                    raise RuntimeError("Browser state service did not stop")
                self._thread = None
            self.registry.clear()
            self._started = False

    def _create_pipe(self, *, first: bool = False):
        import win32pipe
        from miniguard.gateway.pipe_server import _build_current_user_security_attributes
        return win32pipe.CreateNamedPipe(
            self.pipe_name, win32pipe.PIPE_ACCESS_DUPLEX | (0x00080000 if first else 0),
            win32pipe.PIPE_TYPE_MESSAGE | win32pipe.PIPE_READMODE_MESSAGE |
            win32pipe.PIPE_NOWAIT | 0x00000008,  # PIPE_REJECT_REMOTE_CLIENTS
            MAX_WORKERS + 1, MAX_RPC_BYTES, MAX_RPC_BYTES, 1000,
            _build_current_user_security_attributes())

    def _serve(self, pipe) -> None:
        import pywintypes
        import win32file
        import win32pipe
        workers: set[threading.Thread] = set()
        try:
            while not self._stop.is_set():
                workers = {worker for worker in workers if worker.is_alive()}
                if len(workers) >= MAX_WORKERS:
                    self._stop.wait(0.01)
                    continue
                try:
                    win32pipe.ConnectNamedPipe(pipe, None)
                except pywintypes.error as exc:
                    if exc.winerror == 536:  # ERROR_PIPE_LISTENING
                        self._stop.wait(0.01)
                        continue
                    if exc.winerror == 232:  # A client disconnected before acceptance.
                        win32pipe.DisconnectNamedPipe(pipe)
                        continue
                    if exc.winerror != 535:  # ERROR_PIPE_CONNECTED
                        raise
                # Keep at least one owned instance alive throughout the service lifetime.
                next_pipe = self._create_pipe()
                worker = threading.Thread(target=self._handle, args=(pipe,), daemon=True)
                workers.add(worker)
                worker.start()
                pipe = next_pipe
        finally:
            win32file.CloseHandle(pipe)
            for worker in workers:
                worker.join(timeout=RPC_TIMEOUT + 0.5)

    def _handle(self, pipe) -> None:
        import pywintypes
        import win32file
        import win32pipe
        deadline = time.monotonic() + RPC_TIMEOUT
        try:
            while not self._stop.is_set() and time.monotonic() < deadline:
                try:
                    code, raw = win32file.ReadFile(pipe, MAX_RPC_BYTES)
                    if code or not raw:
                        return
                    break
                except pywintypes.error as exc:
                    if exc.winerror != 232:  # ERROR_NO_DATA: connected but not yet written
                        return
                    self._stop.wait(0.01)
            else:
                return
            try:
                request = json.loads(raw.decode("utf-8"))
            except (ValueError, UnicodeError):
                return
            response = self.dispatch(request)
            win32file.WriteFile(pipe, json.dumps(response).encode("utf-8"))
            # Allow CallNamedPipe to consume the response and close, without an unbounded flush.
            while not self._stop.is_set() and time.monotonic() < deadline:
                try:
                    win32pipe.PeekNamedPipe(pipe, 0)
                except pywintypes.error:
                    break
                self._stop.wait(0.01)
        except (OSError, pywintypes.error):
            pass
        finally:
            try:
                win32pipe.DisconnectNamedPipe(pipe)
            except pywintypes.error:
                pass
            win32file.CloseHandle(pipe)
