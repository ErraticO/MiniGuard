"""Windows browser engine lifecycle; never take ownership of an external engine."""
from __future__ import annotations

import asyncio
import os
from pathlib import Path
import subprocess
import sys

from miniguard.gateway.pipe_server import call_named_pipe, default_pipe_name

START_TIMEOUT = 10.0
PROBE_TIMEOUT = 0.5
POLL_INTERVAL = 0.1
STOP_TIMEOUT = 3.0


class BrowserEngine:
    """Call ensure_started after browser enable, and stop on management shutdown.

    Both async methods return {ready: bool, owned: bool, status: str}.
    ready means pipe health only, not verified browser protection. Failed startup
    never returns ready=True. Only the child created by this instance is stopped.
    serve currently requires a data directory whose final component is MiniGuard.
    """

    def __init__(self, data_dir: str | Path, workspace: str | Path | None = None) -> None:
        self.data_dir = Path(data_dir).resolve()
        self.workspace = Path(workspace).resolve() if workspace is not None else None
        self._process: subprocess.Popen | None = None
        self._lock = asyncio.Lock()

    def _result(self, status: str, *, ready: bool = False) -> dict:
        return {"ready": ready, "owned": self._process is not None, "status": status}

    async def _healthy(self, pipe: str) -> bool:
        try:
            response = await asyncio.wait_for(
                asyncio.to_thread(
                    call_named_pipe, pipe, {"op": "health"},
                    timeout_ms=max(1, int(PROBE_TIMEOUT * 1000)),
                ),
                timeout=PROBE_TIMEOUT,
            )
            return isinstance(response, dict) and response.get("status") == "ok" and response.get("pipe") == pipe
        except Exception:
            # Do not expose pipe errors, child output, or credentials to callers.
            return False

    async def ensure_started(self) -> dict:
        """Return external/started, or a fail-closed unsupported/failed status.

        Concurrent starts/stops on this instance are serialized. Cancellation is
        propagated only after cleaning up any owned child.
        """
        async with self._lock:
            if sys.platform != "win32":
                return self._result("unsupported_platform")
            try:
                async with asyncio.timeout(START_TIMEOUT):
                    pipe = default_pipe_name()
                    if self._process is not None and self._process.poll() is not None:
                        await self._stop_owned()
                    if await self._healthy(pipe):
                        return self._result("started" if self._process else "external", ready=True)
                    if self._process is None:
                        # cli.serve resolves LOCALAPPDATA / MiniGuard. Never silently
                        # point the engine at a different store, or mutate os.environ.
                        if self.data_dir.name.lower() != "miniguard":
                            return self._result("unsupported_data_dir")
                        if self.workspace is None:
                            return self._result("workspace_required")
                        env = os.environ.copy()
                        env["LOCALAPPDATA"] = str(self.data_dir.parent)
                        self._process = subprocess.Popen(
                            [sys.executable, "-m", "miniguard", "serve", "--port", "0",
                             "--workspace", str(self.workspace), "--skip-preflight"],
                            stdin=subprocess.DEVNULL,
                            stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL,
                            env=env,
                            creationflags=subprocess.CREATE_NO_WINDOW,
                        )
                    while self._process.poll() is None:
                        if await self._healthy(pipe):
                            if self._process.poll() is None:
                                return self._result("started", ready=True)
                            break
                        await asyncio.sleep(POLL_INTERVAL)
                    status = "exited"
            except asyncio.CancelledError:
                await self._stop_owned()
                raise
            except TimeoutError:
                status = "timeout"
            except Exception:
                status = "failed"
            await self._stop_owned()
            return self._result(status)

    async def _stop_owned(self) -> None:
        process = self._process
        if process is None:
            return
        if process.poll() is None:
            process.terminate()
        try:
            await asyncio.to_thread(process.wait, timeout=STOP_TIMEOUT)
        except subprocess.TimeoutExpired:
            process.kill()
            await asyncio.to_thread(process.wait, timeout=STOP_TIMEOUT)
        # Retain the handle if cleanup fails so a later stop can retry.
        self._process = None

    async def stop(self) -> dict:
        """Terminate/reap only our child (kill after timeout); safe to repeat."""
        async with self._lock:
            await self._stop_owned()
            return self._result("stopped")
