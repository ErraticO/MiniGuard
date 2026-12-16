"""Windows user-SID-restricted Named Pipe IPC server and client for hooks/hosts."""

from __future__ import annotations

from dataclasses import asdict
import json
import os
import sys
import threading
from typing import Any, Callable, Iterable

from miniguard.adapters.cursor_hook import evaluate_cursor_prompt
from miniguard.adapters.web_sidebar import consume_web_release, process_web_sidebar_submission
from miniguard.audit.telemetry import AuditLogger
from miniguard.desktop.clipboard_guard import sanitize_clipboard_text
from miniguard.configuration import configured_policy
from miniguard.domain.policy import PolicySet
from miniguard.domain.state_machine import ReleaseTicketStore
from miniguard.vault.session_vault import SessionVault


class PipeUnavailableError(RuntimeError):
    """Raised when the local Windows Named Pipe engine cannot be reached."""


def default_pipe_name() -> str:
    """Compute current-user-scoped Windows Named Pipe name."""
    if sys.platform == "win32":
        import win32api
        import win32security

        token = win32security.OpenProcessToken(
            win32api.GetCurrentProcess(),
            win32security.TOKEN_QUERY,
        )
        sid, _ = win32security.GetTokenInformation(token, win32security.TokenUser)
        sid_str = win32security.ConvertSidToStringSid(sid)
        return rf"\\.\pipe\miniguard-{sid_str}"
    user = os.environ.get("USER", "local")
    return rf"\\.\pipe\miniguard-{user}"


def _build_current_user_security_attributes() -> Any:
    import win32api
    import win32con
    import win32security

    token = win32security.OpenProcessToken(
        win32api.GetCurrentProcess(),
        win32security.TOKEN_QUERY,
    )
    user_sid, _ = win32security.GetTokenInformation(token, win32security.TokenUser)

    dacl = win32security.ACL()
    dacl.AddAccessAllowedAce(
        win32security.ACL_REVISION,
        win32con.GENERIC_READ | win32con.GENERIC_WRITE,
        user_sid,
    )
    sd = win32security.SECURITY_DESCRIPTOR()
    sd.SetSecurityDescriptorOwner(user_sid, False)
    sd.SetSecurityDescriptorDacl(1, dacl, 0)

    sa = win32security.SECURITY_ATTRIBUTES()
    sa.SECURITY_DESCRIPTOR = sd
    sa.bInheritHandle = False
    return sa


class NamedPipeEngineServer:
    """Windows Named Pipe RPC server serving Cursor hooks and Web Native Messaging hosts."""

    def __init__(
        self,
        *,
        pipe_name: str | None = None,
        policy: PolicySet | None = None,
        config_store: object | None = None,
        vault: SessionVault | None = None,
        ticket_store: ReleaseTicketStore | None = None,
        audit_logger: AuditLogger | None = None,
        accounts_provider: Callable[[], Iterable[str]] = lambda: (),
        customers_provider: Callable[[], Iterable[str]] = lambda: (),
    ) -> None:
        if sys.platform != "win32":
            raise RuntimeError("NamedPipeEngineServer requires Windows")
        self.pipe_name = pipe_name or default_pipe_name()
        self.policy = policy or PolicySet()
        if config_store is not None:
            from dataclasses import replace
            self.policy = replace(self.policy, config_store=config_store)
        self.vault = vault or SessionVault()
        self.ticket_store = ticket_store or ReleaseTicketStore()
        self.audit_logger = audit_logger or AuditLogger()
        self.accounts_provider = accounts_provider
        self.customers_provider = customers_provider
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None

    def dispatch(self, request: dict[str, Any]) -> dict[str, Any]:
        op = request.get("op")
        if op == "health":
            return {"status": "ok", "pipe": self.pipe_name}
        if op == "inspect_cursor":
            result = evaluate_cursor_prompt(
                request.get("payload", {}),
                session_id=str(request.get("session_id", "cursor_default")),
                vault=self.vault,
                policy=self.policy,
                accounts=self.accounts_provider(),
                customers=self.customers_provider(),
                audit_logger=self.audit_logger,
            )
            return result.to_cursor_json()
        if op == "consume_web_release":
            return consume_web_release(
                request.get("payload", {}), ticket_store=self.ticket_store, policy=self.policy,
                accounts=self.accounts_provider(), customers=self.customers_provider(),
            )
        if op == "inspect_web":
            resp = process_web_sidebar_submission(
                request.get("payload", {}),
                vault=self.vault,
                ticket_store=self.ticket_store,
                policy=self.policy,
                accounts=self.accounts_provider(),
                customers=self.customers_provider(),
                audit_logger=self.audit_logger,
            )
            return asdict(resp)
        if op == "inspect_clipboard":
            res = sanitize_clipboard_text(
                str(request.get("text", "")),
                session_id=str(request.get("session_id", "desktop_default")),
                vault=self.vault,
                policy=self.policy,
                accounts=self.accounts_provider(),
                customers=self.customers_provider(),
                audit_logger=self.audit_logger,
            )
            return asdict(res)
        return {"status": "error", "message": f"Unknown op: {op}"}

    def start(self) -> None:
        if self._thread is not None:
            return
        self._stop_event.clear()
        ready_event = threading.Event()
        startup_error: list[BaseException] = []
        self._thread = threading.Thread(
            target=self._serve_loop,
            args=(ready_event, startup_error),
            daemon=True,
        )
        self._thread.start()
        ready_event.wait(timeout=5.0)
        if startup_error:
            raise RuntimeError("Failed to start NamedPipeEngineServer") from startup_error[0]

    def stop(self) -> None:
        self._stop_event.set()
        try:
            # Poke pipe once so ConnectNamedPipe unblocks cleanly on shutdown.
            call_named_pipe(self.pipe_name, {"op": "health"}, timeout_ms=300)
        except Exception:
            pass
        if self._thread is not None:
            self._thread.join(timeout=3.0)
            self._thread = None

    def _create_pipe_instance(self, sa: Any) -> int:
        import win32pipe

        return win32pipe.CreateNamedPipe(
            self.pipe_name,
            win32pipe.PIPE_ACCESS_DUPLEX,
            win32pipe.PIPE_TYPE_MESSAGE | win32pipe.PIPE_READMODE_MESSAGE | win32pipe.PIPE_WAIT,
            win32pipe.PIPE_UNLIMITED_INSTANCES,
            65536,
            65536,
            1000,
            sa,
        )

    def _serve_loop(
        self,
        ready_event: threading.Event,
        startup_error: list[BaseException],
    ) -> None:
        import win32file
        import win32pipe

        try:
            sa = _build_current_user_security_attributes()
            pipe = self._create_pipe_instance(sa)
        except BaseException as exc:
            startup_error.append(exc)
            ready_event.set()
            return

        ready_event.set()

        while not self._stop_event.is_set():
            next_pipe: int | None = None
            try:
                win32pipe.ConnectNamedPipe(pipe, None)
                if self._stop_event.is_set():
                    break
                # Pre-create next instance before serving current request so zero-instance gaps cannot occur.
                next_pipe = self._create_pipe_instance(sa)
                _, raw = win32file.ReadFile(pipe, 1024 * 1024)
                req = json.loads(raw.decode("utf-8"))
                resp = self.dispatch(req)
                win32file.WriteFile(pipe, json.dumps(resp, ensure_ascii=False).encode("utf-8"))
                win32file.FlushFileBuffers(pipe)
            except Exception as exc:
                try:
                    err = json.dumps({"status": "error", "message": str(exc)}).encode("utf-8")
                    win32file.WriteFile(pipe, err)
                except Exception:
                    pass
            finally:
                try:
                    win32pipe.DisconnectNamedPipe(pipe)
                except Exception:
                    pass
                win32file.CloseHandle(pipe)

            if self._stop_event.is_set():
                if next_pipe is not None:
                    win32file.CloseHandle(next_pipe)
                break
            pipe = next_pipe if next_pipe is not None else self._create_pipe_instance(sa)


def call_named_pipe(
    pipe_name: str, payload: dict[str, Any], *, timeout_ms: int = 2000
) -> dict[str, Any]:
    """Send one JSON message to the user-scoped Windows Named Pipe and read response."""
    if sys.platform != "win32":
        raise PipeUnavailableError("Named pipes are only supported on Windows")
    import pywintypes
    import win32pipe

    raw_req = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    try:
        raw_resp = win32pipe.CallNamedPipe(pipe_name, raw_req, 1024 * 1024, timeout_ms)
    except pywintypes.error as exc:
        raise PipeUnavailableError(f"MiniGuard pipe unavailable: {exc}") from exc
    return json.loads(raw_resp.decode("utf-8"))
