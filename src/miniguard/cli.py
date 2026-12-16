"""MiniGuard command-line interface."""

from __future__ import annotations

import asyncio
import json
import os
from pathlib import Path
import sys

import click

from miniguard.i18n import get_locale, translate, translate_prose
from miniguard.i18n.click_support import LocalizedGroup

from miniguard.audit.telemetry import AuditLogger
from miniguard.desktop.clipboard_guard import sanitize_windows_clipboard_in_place
from miniguard.domain.models import Mode
from miniguard.configuration import ConfigStore, SharedConfiguration
from miniguard.projects import ProjectScanner, ProjectStore
from miniguard.block_reporting import block_reporter_from_env
from miniguard.domain.policy import PolicySet
from miniguard.gateway.llm_server import LocalLLMGateway
from miniguard.gateway.pipe_server import (
    NamedPipeEngineServer,
    PipeUnavailableError,
    call_named_pipe,
    default_pipe_name,
)
from miniguard.launcher.doctor import run_doctor_checks
from miniguard.launcher.client_config import ClientConfigError, ClientUpstream, discover_client_upstream, validate_upstream
from miniguard.launcher.native_host import install_native_messaging_manifest, run_stdio_loop
from miniguard.launcher.profiles import (
    detect_codex_status,
    install_codex_profile,
    remove_codex_profile,
)
from miniguard.launcher.runner import run_protected_command
from miniguard.vault.accounts import AccountListStore, CustomerDictStore
from miniguard.vault.session_vault import SessionRegistry, SessionVault
from miniguard.vault.store import ProtectedCredentialStore, SecretStoreError


def _watch_message(message: str) -> str:
    """Localize the fixed watch envelope, retaining opaque technical summaries."""
    prefix, separator, summary = message.partition(" hits: ")
    if prefix.startswith("[watch] ") and separator:
        return translate("cli.watch_hit", request_id=prefix[len("[watch] "):], summary=summary)
    return message


def _default_data_dir() -> Path:
    base = os.environ.get("LOCALAPPDATA") or str(Path.home())
    return Path(base) / "MiniGuard"


def _project_message(en: str, zh: str, ja: str) -> str:
    return {"zh-CN": zh, "ja": ja}.get(get_locale(), en)


def _on_project_block():
    reporter = block_reporter_from_env()

    def notify(request_id, segments, findings):
        # Never prompt on the gateway thread or expose finding plaintext.
        safe_id = str(request_id)[:128]
        if not all(c.isascii() and (c.isalnum() or c in "_-") for c in safe_id):
            safe_id = "[local]"
        click.echo(_project_message(
            f"[MiniGuard] Blocked request {safe_id}. Scan/manage this workspace, then retry in your client.",
            f"[MiniGuard] 请求 {safe_id} 已拦截。请扫描或管理此项目，然后回到客户端重试。",
            f"[MiniGuard] リクエスト {safe_id} をブロックしました。プロジェクトを確認し、クライアントから再送してください。"), err=True)
        if reporter is not None:
            reporter(request_id, segments, findings)

    return notify


def _project_preflight(data_dir, workspace, skip, policy, accounts, customers, entry_type="agent_launcher"):
    try:
        store = ProjectStore(data_dir, workspace, protected=True)
        click.echo(f"[MiniGuard] workspace: {store.workspace}", err=True)
        if skip:
            click.echo(_project_message(
                "Preflight explicitly skipped; runtime content blocking remains active.",
                "已明确跳过本次预检；运行时内容拦截仍然启用。",
                "事前スキャンを明示的にスキップしました。実行時のブロックは有効です。"), err=True)
            return store
        active, pipeline = SharedConfiguration(policy.config_store,
            accounts_provider=accounts.list_accounts, customers_provider=customers.list_customers).snapshot(policy, entry_type)
        click.echo(f"[MiniGuard] rules: {active.version}; disabled: {len(active.disabled_builtin_rules)}", err=True)
        click.echo(f"[MiniGuard] ignores: {json.dumps(store.read()['ignore_patterns'], ensure_ascii=True)}", err=True)
        result = ProjectScanner(store, pipeline, rule_version=active.version).scan()
        try:
            report = result.public()
            coverage = report["coverage"]
            click.echo(f"[MiniGuard] scan: {report['status']}; allowlist: {report['allowlist_version']}; "
                       f"coverage: {json.dumps({k: len(v) if isinstance(v, list) else v for k, v in coverage.items()}, ensure_ascii=True)}", err=True)
            pending = [item for item in report["findings"] if not item["allowlisted"]]
            interactive = sys.stdin.isatty() and sys.stderr.isatty()
            if pending and not interactive:
                raise click.ClickException(_project_message(
                    "Unapproved findings require local interactive review; use manage or explicitly --skip-preflight.",
                    "未确认命中需要本地交互确认；请使用管理台或明确指定 --skip-preflight。",
                    "未承認の検出項目は対話的な確認が必要です。管理画面または明示的な --skip-preflight を使用してください。"))
            unresolved = 0
            for item in pending:
                click.echo(f"[MiniGuard] {item['id']} [redacted] risk={item['risk']} count={item['count']}", err=True)
                sources = [{"path": occurrence["path"], "line": occurrence["line"]}
                           for occurrence in item.get("occurrences", [])[:5]]
                click.echo(json.dumps({"rules": item.get("rules", []), "sources": sources}, ensure_ascii=True), err=True)
                choice = click.prompt(_project_message(
                    "Action: keep / test_data / known_content", "操作：keep 保留 / test_data 测试数据 / known_content 已知且允许发送",
                    "操作: keep 保留 / test_data テストデータ / known_content 送信を許可"),
                    type=click.Choice(["keep", "test_data", "known_content"]), default="keep", err=True)
                if choice == "keep":
                    unresolved += 1
                    continue
                high_risk = item["risk"] == "block" or bool(item.get("manual_confirm"))
                if high_risk and not click.confirm(_project_message(
                    "HIGH RISK: explicitly allow this exact credential/value to leave this project?",
                    "高风险：明确允许此凭证或精确值从当前项目外发？",
                    "高リスク: この認証情報・値をこのプロジェクトから送信することを明示的に許可しますか？"), default=False, err=True):
                    unresolved += 1
                    continue
                store.add(result.value(item["id"]), choice, store.read()["version"], confirm_high_risk=high_risk)
            if unresolved or report["status"] != "complete":
                if not interactive or not click.confirm(_project_message(
                    "Unresolved findings or incomplete coverage remain. Start with runtime blocking?",
                    "仍有未处理命中或扫描覆盖不完整。确认启动并保持运行时拦截？",
                    "未解決の検出または未スキャン範囲があります。実行時ブロックを有効にして開始しますか？"), default=False, err=True):
                    raise click.ClickException("Preflight risk acknowledgment required")
        finally:
            result.clear_details()
        return store
    except (OSError, ValueError, SecretStoreError, KeyError) as exc:
        # Avoid printing exception strings that could contain original values.
        raise click.ClickException("Project binding/preflight failed; review local configuration") from exc


def _make_key_provider(creds: ProtectedCredentialStore, *, anthropic: bool = False):
    def _provider(host: str) -> str | None:
        saved = creds.get_upstream_key(host)
        if saved:
            return saved
        if anthropic:
            return os.environ.get("MINIGUARD_ANTHROPIC_API_KEY") or os.environ.get("ANTHROPIC_API_KEY")
        return os.environ.get("MINIGUARD_UPSTREAM_API_KEY") or os.environ.get("OPENAI_API_KEY")

    return _provider


def _resolve_launch(command, upstream, anthropic_upstream, creds):
    try:
        discovered = discover_client_upstream(command)
    except ClientConfigError as exc:
        raise click.ClickException(translate_prose(str(exc))) from None
    openai_key = _make_key_provider(creds)
    anthropic_key = _make_key_provider(creds, anthropic=True)
    if discovered:
        explicit = anthropic_upstream if discovered.client == "claude" else upstream
        if discovered.client == "codex" and discovered.auth_mode == "chatgpt":
            if explicit or discovered.endpoint_explicit:
                raise click.ClickException(translate("cli.chatgpt_upstream"))
            click.echo(translate("cli.chatgpt_mode"), err=True)
            return ("https://chatgpt.com/backend-api/codex", lambda host: None,
                    anthropic_upstream or "https://api.anthropic.com", anthropic_key, True, False)
        if discovered.client == "claude" and discovered.auth_mode == "claude_subscription":
            if explicit and explicit.rstrip("/") != "https://api.anthropic.com":
                raise click.ClickException(translate("cli.claude_upstream"))
            click.echo(translate("cli.claude_mode"), err=True)
            return (upstream or "https://api.openai.com/v1", lambda host: None,
                    "https://api.anthropic.com", lambda host: None, False, True)
        if discovered.client == "codex" and not explicit and not discovered.endpoint_explicit:
            raise click.ClickException(
                (translate("cli.unknown_auth") if discovered.auth_mode == "unknown" else "")
                + translate("cli.missing_upstream")
            )
        endpoint = explicit or discovered.base_url
        try:
            validate_upstream(ClientUpstream(discovered.client, endpoint))
        except (ClientConfigError, ValueError):
            raise click.ClickException(translate("cli.invalid_upstream")) from None
        # Never reuse a discovered credential for an explicitly different destination.
        fallback = discovered.api_key if endpoint.rstrip("/") == discovered.base_url.rstrip("/") else None
        from urllib.parse import urlsplit
        host = urlsplit(endpoint).netloc.lower()
        override_name = "MINIGUARD_ANTHROPIC_API_KEY" if discovered.client == "claude" else "MINIGUARD_UPSTREAM_API_KEY"
        key = creds.get_upstream_key(host) or os.environ.get(override_name) or fallback
        if not key:
            raise click.ClickException(
                (translate("cli.unknown_auth") if discovered.client == "codex" and discovered.auth_mode == "unknown" else "")
                + translate("cli.missing_key")
            )
        if urlsplit(endpoint).scheme == "http" and urlsplit(endpoint).hostname not in {"localhost", "127.0.0.1", "::1"}:
            click.echo(
                translate("cli.http_warning"),
                err=True,
            )
        bound_key = lambda requested_host: key if requested_host == host else None
        if discovered.client == "claude":
            anthropic_upstream, anthropic_key = endpoint, bound_key
        else:
            upstream, openai_key = endpoint, bound_key
        click.echo(translate("cli.auto_configured", client=discovered.client), err=True)
    return (upstream or "https://api.openai.com/v1", openai_key,
            anthropic_upstream or "https://api.anthropic.com", anthropic_key, False, False)


@click.group(cls=LocalizedGroup, help="cli.description")
@click.option("--lang", type=click.Choice(["auto", "zh-CN", "en", "ja"]), default=None, help="cli.lang")
def main(lang: str | None) -> None:
    """MiniGuard local AI send-guard and agent DLP CLI."""


@main.command()
def doctor() -> None:
    """cli.doctor"""
    report = asyncio.run(run_doctor_checks())
    click.echo(translate("cli.doctor_header", backend=report.phone_backend))
    for item in report.checks:
        status = "PASS" if item.passed else "FAIL"
        click.echo(f"  [{status}] {item.name}: {translate("doctor." + item.name)}")
    if not report.all_passed:
        sys.exit(1)


@main.command(context_settings={"ignore_unknown_options": True})
@click.option("--upstream", default=None, help="cli.upstream")
@click.option("--anthropic-upstream", default=None, help="cli.anthropic_upstream")
@click.option("--workspace", required=True, type=click.Path(exists=True, file_okay=False, path_type=Path), help="cli.workspace")
@click.option("--skip-preflight", is_flag=True, help="Explicitly skip project preflight; runtime blocking remains active.")
@click.argument("command", nargs=-1, required=True)
def run(upstream: str, anthropic_upstream: str, workspace: Path, skip_preflight: bool, command: tuple[str, ...]) -> None:
    """cli.run"""
    data_dir = _default_data_dir()
    accounts = AccountListStore(data_dir / "accounts.dpapi", protected=True)
    customers = CustomerDictStore(data_dir / "customers.dpapi", protected=True)
    creds = ProtectedCredentialStore(data_dir / "secrets")

    policy = PolicySet(mode=Mode.AUTO, config_store=ConfigStore(data_dir))
    project_store = _project_preflight(data_dir, workspace, skip_preflight, policy, accounts, customers)

    upstream, openai_key, anthropic_upstream, anthropic_key, subscription, claude_subscription = _resolve_launch(
        command, upstream, anthropic_upstream, creds,
    )
    code = run_protected_command(
        command,
        upstream_base_url=upstream,
        upstream_api_key_provider=openai_key,
        codex_subscription=subscription,
        claude_subscription=claude_subscription,
        anthropic_upstream_base_url=anthropic_upstream,
        anthropic_api_key_provider=anthropic_key,
        policy=policy,
        project_store=project_store,
        workspace=project_store.workspace,
        on_block=_on_project_block(),
        accounts_provider=accounts.list_accounts,
        customers_provider=customers.list_customers,
        audit_logger=AuditLogger(data_dir / "logs" / "audit.jsonl"),
    )
    sys.exit(code)


@main.command(context_settings={"ignore_unknown_options": True})
@click.option("--upstream", default=None, help="cli.upstream")
@click.option("--anthropic-upstream", default=None, help="cli.anthropic_upstream")
@click.option("--workspace", required=True, type=click.Path(exists=True, file_okay=False, path_type=Path), help="cli.workspace")
@click.option("--skip-preflight", is_flag=True, help="Explicitly skip project preflight; runtime blocking remains active.")
@click.argument("command", nargs=-1, required=True)
def watch(upstream: str, anthropic_upstream: str, workspace: Path, skip_preflight: bool, command: tuple[str, ...]) -> None:
    """cli.watch"""
    data_dir = _default_data_dir()
    accounts = AccountListStore(data_dir / "accounts.dpapi", protected=True)
    customers = CustomerDictStore(data_dir / "customers.dpapi", protected=True)
    creds = ProtectedCredentialStore(data_dir / "secrets")

    policy = PolicySet(mode=Mode.WATCH, config_store=ConfigStore(data_dir))
    project_store = _project_preflight(data_dir, workspace, skip_preflight, policy, accounts, customers)

    upstream, openai_key, anthropic_upstream, anthropic_key, subscription, claude_subscription = _resolve_launch(
        command, upstream, anthropic_upstream, creds,
    )
    code = run_protected_command(
        command,
        upstream_base_url=upstream,
        upstream_api_key_provider=openai_key,
        codex_subscription=subscription,
        claude_subscription=claude_subscription,
        anthropic_upstream_base_url=anthropic_upstream,
        anthropic_api_key_provider=anthropic_key,
        policy=policy,
        project_store=project_store,
        workspace=project_store.workspace,
        on_block=_on_project_block(),
        accounts_provider=accounts.list_accounts,
        customers_provider=customers.list_customers,
        audit_logger=AuditLogger(data_dir / "logs" / "audit.jsonl"),
        on_watch_hit=lambda msg: click.echo(_watch_message(msg), err=True),
    )
    sys.exit(code)


@main.command()
@click.option("--port", default=18789, show_default=True, type=int, help="cli.port")
@click.option("--upstream", default="https://api.openai.com/v1", show_default=True, help="cli.upstream")
@click.option("--anthropic-upstream", default="https://api.anthropic.com", show_default=True, help="cli.anthropic_upstream")
@click.option("--workspace", required=True, type=click.Path(exists=True, file_okay=False, path_type=Path), help="cli.workspace")
@click.option("--skip-preflight", is_flag=True, help="Explicitly skip project preflight; runtime blocking remains active.")
def serve(port: int, upstream: str, anthropic_upstream: str, workspace: Path, skip_preflight: bool) -> None:
    """cli.serve"""
    data_dir = _default_data_dir()
    accounts = AccountListStore(data_dir / "accounts.dpapi", protected=True)
    customers = CustomerDictStore(data_dir / "customers.dpapi", protected=True)
    creds = ProtectedCredentialStore(data_dir / "secrets")
    audit_logger = AuditLogger(data_dir / "logs" / "audit.jsonl")
    vault = SessionVault()
    registry = SessionRegistry()
    policy = PolicySet(mode=Mode.AUTO, config_store=ConfigStore(data_dir))

    project_store = _project_preflight(data_dir, workspace, skip_preflight, policy, accounts, customers, "serve_profile")

    session = registry.create_session(destination="local_profile", entry_type="serve_profile")
    gateway = LocalLLMGateway(
        upstream_base_url=upstream,
        upstream_api_key_provider=_make_key_provider(creds, anthropic=False),
        anthropic_upstream_base_url=anthropic_upstream,
        anthropic_api_key_provider=_make_key_provider(creds, anthropic=True),
        policy=policy,
        project_store=project_store,
        on_block=_on_project_block(),
        vault=vault,
        session_registry=registry,
        audit_logger=audit_logger,
        accounts_provider=accounts.list_accounts,
        customers_provider=customers.list_customers,
    )
    pipe_server = (
        NamedPipeEngineServer(
            policy=policy,
            vault=vault,
            ticket_store=gateway.ticket_store,
            audit_logger=audit_logger,
            accounts_provider=accounts.list_accounts,
            customers_provider=customers.list_customers,
        )
        if sys.platform == "win32"
        else None
    )

    async def _run() -> None:
        bound = await gateway.start(port=port)
        if pipe_server is not None:
            pipe_server.start()
        click.echo(translate("cli.listening", port=bound))
        click.echo(translate("cli.session_token", token=session.ephemeral_token))
        if pipe_server is not None:
            click.echo(translate("cli.pipe", pipe=pipe_server.pipe_name))
        try:
            await asyncio.Event().wait()
        finally:
            if pipe_server is not None:
                pipe_server.stop()
            await gateway.stop()
            registry.close_session(session.session_id, vault)

    try:
        asyncio.run(_run())
    except KeyboardInterrupt:
        pass


@main.command("manage")
@click.option("--port", default=18790, show_default=True, type=click.IntRange(0, 65535), help="cli.port")
@click.option("--workspace", type=click.Path(exists=True, file_okay=False, path_type=Path), default=Path.cwd, help="cli.workspace")
def manage(port: int, workspace: Path) -> None:
    """cli.manage"""
    from miniguard.management.app import ManagementServer

    server = ManagementServer(_default_data_dir(), workspace)

    async def _run() -> None:
        try:
            bound = await server.start(port)
            click.echo(translate("cli.management", port=bound))
            click.echo(translate("management.pairing_code", code=server.pairing_code))
            click.echo(translate("cli.authorized_workspace", workspace=server.workspace))
            click.echo(translate("cli.confirmation"))
            await asyncio.Event().wait()
        finally:
            await server.stop()

    try:
        asyncio.run(_run())
    except KeyboardInterrupt:
        pass


@main.command("clipboard")
@click.option("--keep-on-block", is_flag=True, help="cli.keep_on_block")
def clipboard_sanitize(keep_on_block: bool) -> None:
    """cli.clipboard"""
    data_dir = _default_data_dir()
    accounts = AccountListStore(data_dir / "accounts.dpapi", protected=True)
    customers = CustomerDictStore(data_dir / "customers.dpapi", protected=True)
    audit_logger = AuditLogger(data_dir / "logs" / "audit.jsonl")
    vault = SessionVault()
    res = sanitize_windows_clipboard_in_place(
        session_id="desktop_cli",
        vault=vault,
        policy=PolicySet(mode=Mode.AUTO, config_store=ConfigStore(data_dir)),
        accounts=accounts.list_accounts(),
        customers=customers.list_customers(),
        audit_logger=audit_logger,
        clear_on_block=not keep_on_block,
    )
    click.echo(res.message)


@main.command("desktop")
@click.option("--port", default=18789, show_default=True, type=int, help="cli.port")
@click.option("--upstream", default="https://api.openai.com/v1", show_default=True, help="cli.upstream")
@click.option("--anthropic-upstream", default="https://api.anthropic.com", show_default=True, help="cli.anthropic_upstream")
def desktop_tray(port: int, upstream: str, anthropic_upstream: str) -> None:
    """cli.desktop"""
    from miniguard.desktop.tray import WindowsTrayHost

    data_dir = _default_data_dir()
    accounts = AccountListStore(data_dir / "accounts.dpapi", protected=True)
    customers = CustomerDictStore(data_dir / "customers.dpapi", protected=True)
    creds = ProtectedCredentialStore(data_dir / "secrets")
    audit_logger = AuditLogger(data_dir / "logs" / "audit.jsonl")
    vault = SessionVault()
    registry = SessionRegistry()
    policy = PolicySet(mode=Mode.AUTO, config_store=ConfigStore(data_dir))

    gateway = LocalLLMGateway(
        upstream_base_url=upstream,
        upstream_api_key_provider=_make_key_provider(creds, anthropic=False),
        anthropic_upstream_base_url=anthropic_upstream,
        anthropic_api_key_provider=_make_key_provider(creds, anthropic=True),
        policy=policy,
        vault=vault,
        session_registry=registry,
        audit_logger=audit_logger,
        accounts_provider=accounts.list_accounts,
        customers_provider=customers.list_customers,
    )
    pipe_server = NamedPipeEngineServer(
        policy=policy,
        vault=vault,
        ticket_store=gateway.ticket_store,
        audit_logger=audit_logger,
        accounts_provider=accounts.list_accounts,
        customers_provider=customers.list_customers,
    )

    import threading

    gw_ready = threading.Event()
    loop_holder: dict[str, asyncio.AbstractEventLoop] = {}
    stop_holder: dict[str, asyncio.Future[None]] = {}

    def _gw_thread() -> None:
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        loop_holder["loop"] = loop

        async def _serve() -> None:
            await gateway.start(port=port)
            stop_fut: asyncio.Future[None] = loop.create_future()
            stop_holder["fut"] = stop_fut
            gw_ready.set()
            try:
                await stop_fut
            finally:
                await gateway.stop()

        loop.run_until_complete(_serve())
        loop.close()

    t = threading.Thread(target=_gw_thread, daemon=True)
    t.start()
    gw_ready.wait(timeout=5.0)
    pipe_server.start()

    tray = WindowsTrayHost(
        locale=get_locale(),
        on_sanitize_clipboard=lambda: sanitize_windows_clipboard_in_place(
            session_id="desktop_tray",
            vault=vault,
            policy=policy,
            accounts=accounts.list_accounts(),
            customers=customers.list_customers(),
            audit_logger=audit_logger,
        ),
        on_clear_vault=vault.clear_all,
        status_provider=lambda: (
            translate("desktop.gateway_status", port=gateway.bound_port)
        ),
    )
    try:
        tray.run_blocking()
    finally:
        pipe_server.stop()
        loop = loop_holder.get("loop")
        fut = stop_holder.get("fut")
        if loop is not None and fut is not None and not fut.done():
            loop.call_soon_threadsafe(fut.set_result, None)
        t.join(timeout=3.0)


@main.group("browser")
def browser_group() -> None:
    """cli.browser"""


@browser_group.command("install")
@click.option("--extension-id", required=True, help="cli.extension_id")
def browser_install(extension_id: str) -> None:
    """cli.install"""
    path = install_native_messaging_manifest(extension_id=extension_id)
    ext_dir = Path(__file__).resolve().parents[2] / "extensions" / "browser-sidebar"
    click.echo(translate("cli.registered_host", path=path))
    click.echo(translate("cli.extension_path", path=ext_dir))


@main.command("native-host")
def native_host_cmd() -> None:
    """cli.native_host"""
    run_stdio_loop()


@main.command("cursor-hook")
def cursor_hook() -> None:
    """cli.cursor_hook"""
    # Hook transport is UTF-8 JSON, independent of the Windows console code page.
    for stream in (sys.stdin, sys.stdout):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8")
    try:
        raw = sys.stdin.read()
        payload = json.loads(raw)
        resp = call_named_pipe(
            default_pipe_name(),
            {"op": "inspect_cursor", "payload": payload, "session_id": "cursor_default"},
            timeout_ms=2000,
        )
        click.echo(json.dumps(resp, ensure_ascii=False))
    except (PipeUnavailableError, Exception) as exc:
        fail_resp = {
            "continue": False,
            "user_message": f"[MiniGuard Fail-Closed] 本地防护引擎未运行或检查超时，已阻止本次提交: {exc}",
        }
        click.echo(json.dumps(fail_resp, ensure_ascii=False))


@main.group("profile")
def profile_group() -> None:
    """cli.profile"""


@profile_group.command("status")
def profile_status() -> None:
    """cli.status"""
    status = detect_codex_status()
    click.echo(translate("cli.config", path=status.config_path))
    click.echo(translate("cli.profile_installed", installed=status.has_miniguard_profile))
    click.echo(translate("cli.auth_mode", mode=status.auth_mode))
    click.echo(translate("cli.coverage", note=translate("profile." + status.auth_mode)))


@profile_group.command("install-codex")
@click.option("--port", default=18789, show_default=True, type=int, help="cli.port")
def profile_install_codex(port: int) -> None:
    """cli.install"""
    path = install_codex_profile(gateway_port=port)
    click.echo(translate("cli.installed_profile", path=path))


@profile_group.command("remove-codex")
def profile_remove_codex() -> None:
    """cli.uninstall"""
    removed = remove_codex_profile()
    click.echo(translate("cli.removed_profile") if removed else translate("cli.no_profile"))


@main.group("accounts")
def accounts_group() -> None:
    """cli.accounts"""


@accounts_group.command("add")
@click.argument("identifier")
def accounts_add(identifier: str) -> None:
    """cli.add"""
    store = AccountListStore(_default_data_dir() / "accounts.dpapi", protected=True)
    added = store.add(identifier)
    click.echo(translate("cli.added") if added else translate("cli.exists"))


@accounts_group.command("remove")
@click.argument("identifier")
def accounts_remove(identifier: str) -> None:
    """cli.remove"""
    store = AccountListStore(_default_data_dir() / "accounts.dpapi", protected=True)
    removed = store.remove(identifier)
    click.echo(translate("cli.removed") if removed else translate("cli.not_found"))


@accounts_group.command("import")
@click.argument("file_path", type=click.Path(exists=True, path_type=Path))
def accounts_import(file_path: Path) -> None:
    """cli.import"""
    store = AccountListStore(_default_data_dir() / "accounts.dpapi", protected=True)
    res = store.import_utf8_file(file_path)
    click.echo(translate("cli.imported", added=res.added, duplicates=res.duplicates, total=res.total))


@accounts_group.command("list")
def accounts_list() -> None:
    """cli.list"""
    store = AccountListStore(_default_data_dir() / "accounts.dpapi", protected=True)
    for item in store.list_accounts():
        click.echo(item)


@main.group("customers")
def customers_group() -> None:
    """cli.customers"""


@customers_group.command("add")
@click.argument("name")
def customers_add(name: str) -> None:
    """cli.add"""
    store = CustomerDictStore(_default_data_dir() / "customers.dpapi", protected=True)
    added = store.add(name)
    click.echo(translate("cli.added") if added else translate("cli.exists"))


@customers_group.command("remove")
@click.argument("name")
def customers_remove(name: str) -> None:
    """cli.remove"""
    store = CustomerDictStore(_default_data_dir() / "customers.dpapi", protected=True)
    removed = store.remove(name)
    click.echo(translate("cli.removed") if removed else translate("cli.not_found"))


@customers_group.command("import")
@click.argument("file_path", type=click.Path(exists=True, path_type=Path))
def customers_import(file_path: Path) -> None:
    """cli.import"""
    store = CustomerDictStore(_default_data_dir() / "customers.dpapi", protected=True)
    res = store.import_utf8_file(file_path)
    click.echo(translate("cli.imported", added=res.added, duplicates=res.duplicates, total=res.total))


@customers_group.command("list")
def customers_list() -> None:
    """cli.list"""
    store = CustomerDictStore(_default_data_dir() / "customers.dpapi", protected=True)
    for item in store.list_customers():
        click.echo(item)


if __name__ == "__main__":
    main()
