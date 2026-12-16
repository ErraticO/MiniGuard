"""Protected launcher wrapping agent processes with local gateway and egress proxy."""

from __future__ import annotations

import asyncio
import json
import os
import shutil
from pathlib import Path
import subprocess
import threading
from typing import Callable, Iterable, Sequence

from miniguard.audit.telemetry import AuditLogger
from miniguard.configuration import configured_policy
from miniguard.domain.policy import PolicySet
from miniguard.gateway.egress_proxy import ToolEgressProxy
from miniguard.gateway.llm_server import LocalLLMGateway
from miniguard.launcher.client_config import read_settings
from miniguard.vault.session_vault import SessionRegistry, SessionVault


def prepare_command_for_gateway(
    command: Sequence[str],
    *,
    anthropic_base_url: str,
    session_token: str,
    codex_subscription: bool = False,
    claude_subscription: bool = False,
) -> list[str]:
    """Ensure Claude Code CLI honors MiniGuard gateway over ~/.claude/settings.json."""
    cmd = list(command)
    if not cmd:
        return cmd
    exe_stem = Path(cmd[0]).stem.lower()
    if exe_stem == "codex":
        base_url = anthropic_base_url.removesuffix("/anthropic") + "/v1"
        # Append to the option section (before an explicit -- positional separator).
        options = ["-c", 'model_provider="miniguard_runtime"']
        values = {"name": "MiniGuard", "base_url": base_url,
                  "env_key": "OPENAI_API_KEY", "wire_api": "responses",
                  "supports_websockets": False}
        if codex_subscription:
            del values["env_key"]
            values["requires_openai_auth"] = True
        for key, value in values.items():
            options.extend(["-c", f"model_providers.miniguard_runtime.{key}={json.dumps(value)}"])
        if codex_subscription:
            options.extend(["-c", 'model_providers.miniguard_runtime.env_http_headers={"x-miniguard-session"="MINIGUARD_SESSION_TOKEN"}'])
        index = cmd.index("--") if "--" in cmd else len(cmd)
        return [*cmd[:index], *options, *cmd[index:]]
    if exe_stem != "claude":
        return cmd

    override_env = {
        "ANTHROPIC_BASE_URL": anthropic_base_url,
        "ANTHROPIC_API_KEY": session_token,
    }
    if claude_subscription:
        del override_env["ANTHROPIC_API_KEY"]
        override_env["ANTHROPIC_CUSTOM_HEADERS"] = f"x-miniguard-session: {session_token}"
    # Merge into existing --settings if user passed one; otherwise inject --settings after cmd[0].
    for idx, arg in enumerate(cmd[1:], start=1):
        if arg == "--settings" and idx + 1 < len(cmd):
            merged = _merge_claude_settings(cmd[idx + 1], override_env)
            cmd[idx + 1] = merged
            return cmd
        if arg.startswith("--settings="):
            merged = _merge_claude_settings(arg.split("=", 1)[1], override_env)
            cmd[idx] = f"--settings={merged}"
            return cmd

    settings_json = json.dumps({"env": override_env})
    return [cmd[0], "--settings", settings_json, *cmd[1:]]


def _merge_claude_settings(raw_or_path: str, override_env: dict[str, str]) -> str:
    data = read_settings(raw_or_path)
    if not isinstance(data, dict):
        data = {}
    env_block = data.get("env")
    if not isinstance(env_block, dict):
        env_block = {}
    env_block.update(override_env)
    data["env"] = env_block
    return json.dumps(data)


def _git_email(workspace: Path | None = None) -> str:
    """Read the effective Git email in the command's inherited working directory."""
    try:
        completed = subprocess.run(
            ["git", "config", "--get", "user.email"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=2.0,
            check=False,
            **({"cwd": workspace} if workspace is not None else {}),
        )
    except (OSError, subprocess.SubprocessError, UnicodeError):
        return ""
    if completed.returncode != 0:
        return ""
    return completed.stdout.strip()


def run_protected_command(
    command: Sequence[str],
    *,
    upstream_base_url: str,
    upstream_api_key_provider: Callable[[str], str | None],
    anthropic_upstream_base_url: str | None = None,
    anthropic_api_key_provider: Callable[[str], str | None] | None = None,
    policy: PolicySet | None = None,
    config_store: object | None = None,
    accounts_provider: Callable[[], Iterable[str]] = lambda: (),
    customers_provider: Callable[[], Iterable[str]] = lambda: (),
    audit_logger: AuditLogger | None = None,
    enable_egress_proxy: bool = True,
    on_watch_hit: Callable[[str], None] | None = None,
    codex_subscription: bool = False,
    claude_subscription: bool = False,
    project_store: object | None = None,
    on_block: Callable[..., None] | None = None,
    workspace: Path | None = None,
) -> int:
    """Start local gateway + optional egress proxy, run agent command, and wipe session on exit."""
    if not command:
        raise ValueError("Command cannot be empty")

    if claude_subscription and any(os.environ.get(name) for name in (
        "ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN", "CLAUDE_CODE_OAUTH_TOKEN",
    )):
        raise ValueError("Claude subscription mode requires CLI-managed login, not injected credentials")
    if workspace is not None:
        workspace = Path(workspace).resolve(strict=True)
        if not workspace.is_dir():
            raise ValueError("Workspace must be a directory")
    if project_store is not None:
        bound_workspace = Path(project_store.workspace).resolve(strict=True)
        if workspace is not None and workspace != bound_workspace:
            raise ValueError("Workspace does not match bound project")
        workspace = bound_workspace
    vault = SessionVault()
    registry = SessionRegistry()
    gateway = LocalLLMGateway(
        upstream_base_url=upstream_base_url,
        upstream_api_key_provider=upstream_api_key_provider,
        anthropic_upstream_base_url=anthropic_upstream_base_url,
        anthropic_api_key_provider=anthropic_api_key_provider,
        policy=policy,
        config_store=config_store,
        vault=vault,
        session_registry=registry,
        audit_logger=audit_logger,
        accounts_provider=accounts_provider,
        customers_provider=customers_provider,
        on_watch_hit=on_watch_hit,
        project_store=project_store,
        on_block=on_block,
        codex_subscription=codex_subscription,
        claude_subscription=claude_subscription,
    )
    session = registry.create_session(
        destination=gateway.forwarder.destination_host(),
        entry_type="agent_launcher",
    )

    egress_proxy = (
        ToolEgressProxy(
            session_id=session.session_id,
            policy=gateway.policy,
            vault=vault,
            accounts_provider=accounts_provider,
            customers_provider=customers_provider,
            extra_scrub_values=[os.environ.get("USERNAME", ""), _git_email(workspace)],
            project_store=project_store,
            on_block=on_block,
        )
        if enable_egress_proxy
        else None
    )

    ready_event = threading.Event()
    ports: dict[str, int] = {}
    loop_holder: dict[str, asyncio.AbstractEventLoop] = {}
    stop_future_holder: dict[str, asyncio.Future[None]] = {}

    def _serve_thread() -> None:
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        loop_holder["loop"] = loop

        async def _runner() -> None:
            gw_port = await gateway.start(port=0)
            ports["gw"] = gw_port
            if egress_proxy is not None:
                eg_port = await egress_proxy.start(port=0)
                ports["egress"] = eg_port
            stop_future: asyncio.Future[None] = loop.create_future()
            stop_future_holder["fut"] = stop_future
            ready_event.set()
            try:
                await stop_future
            finally:
                if egress_proxy is not None:
                    await egress_proxy.stop()
                await gateway.stop()

        try:
            loop.run_until_complete(_runner())
        finally:
            loop.close()

    thread = threading.Thread(target=_serve_thread, daemon=True)
    thread.start()
    ready_event.wait(timeout=10.0)

    env = os.environ.copy()
    # Management capability belongs only to MiniGuard, never the protected tool.
    from miniguard.block_reporting import REPORT_TOKEN_ENV, REPORT_URL_ENV
    env.pop(REPORT_URL_ENV, None)
    env.pop(REPORT_TOKEN_ENV, None)
    env["OPENAI_BASE_URL"] = f"http://127.0.0.1:{ports['gw']}/v1"
    if codex_subscription:
        env.pop("OPENAI_API_KEY", None)
        env["MINIGUARD_SESSION_TOKEN"] = session.ephemeral_token
    else:
        env["OPENAI_API_KEY"] = session.ephemeral_token
    env["ANTHROPIC_BASE_URL"] = f"http://127.0.0.1:{ports['gw']}/anthropic"
    if claude_subscription:
        for name in ("ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN", "CLAUDE_CODE_OAUTH_TOKEN"):
            env.pop(name, None)
        env["ANTHROPIC_CUSTOM_HEADERS"] = f"x-miniguard-session: {session.ephemeral_token}"
    else:
        env["ANTHROPIC_API_KEY"] = session.ephemeral_token
    env["MINIGUARD_SESSION_MODE"] = gateway.policy.mode.value
    if "egress" in ports:
        proxy_url = f"http://127.0.0.1:{ports['egress']}"
        env["HTTP_PROXY"] = proxy_url
        env["HTTPS_PROXY"] = proxy_url
        env["NO_PROXY"] = "127.0.0.1,localhost"

    try:
        final_cmd = prepare_command_for_gateway(
            command,
            anthropic_base_url=env["ANTHROPIC_BASE_URL"],
            session_token=session.ephemeral_token,
            codex_subscription=codex_subscription,
            claude_subscription=claude_subscription,
        )
        # CreateProcess does not apply PATHEXT like PowerShell does. Resolve npm
        # .cmd shims explicitly while keeping arguments as a list (no shell=True).
        final_cmd[0] = shutil.which(final_cmd[0]) or final_cmd[0]
        completed = subprocess.run(final_cmd, env=env, cwd=workspace)
        return int(completed.returncode)
    finally:
        registry.close_session(session.session_id, vault)
        loop = loop_holder.get("loop")
        fut = stop_future_holder.get("fut")
        if loop is not None and fut is not None and not fut.done():
            loop.call_soon_threadsafe(fut.set_result, None)
        thread.join(timeout=5.0)
