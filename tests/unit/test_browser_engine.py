"""Lifecycle tests use only fake pipes/processes, never a real engine or registry."""
import asyncio
import os
import subprocess
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from miniguard.management import browser_engine as module


@pytest.fixture
def fake(tmp_path, monkeypatch):
    process = Mock()
    process.poll.return_value = None
    process.wait.return_value = 0
    spawn = Mock(return_value=process)
    pipe = r"\\.\pipe\miniguard-test"
    health = Mock(return_value={"status": "ok", "pipe": pipe})
    monkeypatch.setattr(module, "sys", SimpleNamespace(platform="win32", executable="python-test"))
    monkeypatch.setattr(module, "default_pipe_name", lambda: pipe)
    monkeypatch.setattr(module, "call_named_pipe", health)
    monkeypatch.setattr(module.subprocess, "Popen", spawn)
    monkeypatch.setattr(module.subprocess, "CREATE_NO_WINDOW", 0x08000000, raising=False)
    monkeypatch.setattr(module, "POLL_INTERVAL", 0)
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    engine = module.BrowserEngine(tmp_path / "MiniGuard", workspace)
    return SimpleNamespace(engine=engine, process=process, spawn=spawn, health=health, pipe=pipe)


def test_external_engine_is_never_owned_or_stopped(fake):
    async def run():
        assert await fake.engine.ensure_started() == {"ready": True, "owned": False, "status": "external"}
        assert await fake.engine.stop() == {"ready": False, "owned": False, "status": "stopped"}
        await fake.engine.stop()
    asyncio.run(run())
    fake.spawn.assert_not_called()
    fake.process.terminate.assert_not_called()
    fake.health.assert_called_once_with(fake.pipe, {"op": "health"}, timeout_ms=500)


def test_spawn_is_private_and_concurrent_start_is_idempotent(fake):
    fake.health.side_effect = [OSError("unavailable"), *([{"status": "ok", "pipe": fake.pipe}] * 3)]
    environment = dict(os.environ)

    async def run():
        results = await asyncio.gather(fake.engine.ensure_started(), fake.engine.ensure_started())
        assert results == [{"ready": True, "owned": True, "status": "started"}] * 2
        await fake.engine.stop()
        await fake.engine.stop()
    asyncio.run(run())
    fake.spawn.assert_called_once()
    args, kwargs = fake.spawn.call_args
    assert args[0] == ["python-test", "-m", "miniguard", "serve", "--port", "0",
                       "--workspace", str(fake.engine.workspace), "--skip-preflight"]
    assert kwargs["stdin"] == kwargs["stdout"] == kwargs["stderr"] == subprocess.DEVNULL
    assert kwargs["creationflags"] == subprocess.CREATE_NO_WINDOW
    assert kwargs["env"]["LOCALAPPDATA"] == str(fake.engine.data_dir.parent)
    assert dict(os.environ) == environment
    assert not fake.engine.data_dir.exists()
    fake.process.terminate.assert_called_once()
    fake.process.wait.assert_called_once()
    fake.process.kill.assert_not_called()


def test_stop_kills_and_reaps_after_terminate_timeout(fake):
    fake.health.side_effect = [None, {"status": "ok", "pipe": fake.pipe}]
    fake.process.wait.side_effect = [subprocess.TimeoutExpired("engine", 3), 0]

    async def run():
        await fake.engine.ensure_started()
        assert (await fake.engine.stop())["owned"] is False
    asyncio.run(run())
    fake.process.terminate.assert_called_once()
    fake.process.kill.assert_called_once()
    assert fake.process.wait.call_count == 2


def test_start_timeout_is_fail_closed_and_cleans_child(fake, monkeypatch):
    fake.health.return_value = {"status": "error"}
    monkeypatch.setattr(module, "START_TIMEOUT", 0.05)
    result = asyncio.run(fake.engine.ensure_started())
    assert result == {"ready": False, "owned": False, "status": "timeout"}
    fake.process.terminate.assert_called_once()
    fake.process.wait.assert_called_once()


def test_child_exit_is_fail_closed_and_reaped(fake):
    fake.health.return_value = None
    fake.process.poll.return_value = 1
    assert asyncio.run(fake.engine.ensure_started()) == {"ready": False, "owned": False, "status": "exited"}
    fake.process.terminate.assert_not_called()
    fake.process.wait.assert_called_once()


def test_spawn_failure_does_not_leak_exception(fake):
    fake.health.return_value = None
    fake.spawn.side_effect = OSError("secret from environment")
    assert asyncio.run(fake.engine.ensure_started()) == {"ready": False, "owned": False, "status": "failed"}
    fake.process.terminate.assert_not_called()


def test_cancellation_cleans_owned_child(fake, monkeypatch):
    fake.health.return_value = None
    monkeypatch.setattr(module, "POLL_INTERVAL", 60)

    async def run():
        sleeping = asyncio.Event()
        original_sleep = asyncio.sleep

        async def sleep(delay):
            sleeping.set()
            await original_sleep(delay)
        monkeypatch.setattr(module.asyncio, "sleep", sleep)
        task = asyncio.create_task(fake.engine.ensure_started())
        await sleeping.wait()
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        assert (await fake.engine.stop())["owned"] is False
    asyncio.run(run())
    fake.process.terminate.assert_called_once()
    fake.process.wait.assert_called_once()


@pytest.mark.parametrize("response", [{"status": "ok"}, {"status": "ok", "pipe": "wrong"}, [], None])
def test_invalid_health_is_not_ready(fake, response):
    fake.health.return_value = response
    fake.process.poll.return_value = 1
    assert asyncio.run(fake.engine.ensure_started())["ready"] is False


def test_non_windows_does_not_probe_or_spawn(fake):
    module.sys.platform = "linux"
    assert asyncio.run(fake.engine.ensure_started())["status"] == "unsupported_platform"
    fake.health.assert_not_called()
    fake.spawn.assert_not_called()


def test_other_data_dir_fails_closed_without_spawn(fake, tmp_path):
    fake.health.return_value = None
    engine = module.BrowserEngine(tmp_path / "custom", tmp_path)
    assert asyncio.run(engine.ensure_started())["status"] == "unsupported_data_dir"
    fake.spawn.assert_not_called()


def test_missing_workspace_fails_closed_without_spawn(fake, tmp_path):
    fake.health.return_value = None
    engine = module.BrowserEngine(tmp_path / "MiniGuard")
    assert asyncio.run(engine.ensure_started())["status"] == "workspace_required"
    fake.spawn.assert_not_called()


def test_cleanup_failure_retains_handle_for_retry(fake):
    fake.health.side_effect = [None, {"status": "ok", "pipe": fake.pipe}]
    fake.process.terminate.side_effect = [OSError("cannot terminate"), None]

    async def run():
        await fake.engine.ensure_started()
        with pytest.raises(OSError):
            await fake.engine.stop()
        assert fake.engine._process is fake.process
        assert (await fake.engine.stop())["owned"] is False
    asyncio.run(run())
