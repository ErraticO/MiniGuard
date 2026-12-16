"""Loopback-only, authenticated management application. No model traffic is exposed here."""
from __future__ import annotations

import asyncio
from dataclasses import asdict
from datetime import datetime, timezone
from importlib.resources import files
import json
from pathlib import Path
import secrets
import time

from aiohttp import web

CSRF_KEY = web.RequestKey("management_csrf", str)

from miniguard.audit.query import AuditQuery
from miniguard.configuration import ConfigConflictError, ConfigStore, SharedConfiguration
from miniguard.i18n import translate
from miniguard.projects import ProjectStore, ProjectScanner

BLOCK_REPORT_PATH = "/internal/project-blocks"
BLOCK_REPORT_MAX_BYTES = 250000
BLOCK_EVIDENCE_ENUMS = {
    "evidence_levels": frozenset({"explicit_literal", "strong_format", "heuristic_suspect"}),
    "reason_codes": frozenset({"python_string_literal", "scalar_assignment", "python_parse_fallback",
                               "credential_format", "strong_credential_field", "ambiguous_field_entropy",
                               "encoded_content", "python_implicit_concatenation", "non_authorizable_span",
                               "json_string_literal", "toml_string_literal", "javascript_string_literal",
                               "env_scalar_literal", "ini_scalar_literal", "yaml_scalar_literal", "yaml_block_scalar"}),
    "context_kinds": frozenset({"unknown", "text", "python", "json", "toml", "yaml", "env",
                                "ini", "markdown", "javascript"}),
}


def _validate_block_item(item):
    required = {"value", "rule_id", "category", "high_risk"}
    if (not isinstance(item, dict) or not required <= set(item)
            or set(item) - required - set(BLOCK_EVIDENCE_ENUMS) - {"can_allowlist", "manual_confirm"}):
        raise ValueError()
    if (not isinstance(item["value"], str) or not 1 <= len(item["value"]) <= 65536
            or any(not isinstance(item[k], str) or not 1 <= len(item[k]) <= 128 for k in ("rule_id", "category"))
            or type(item["high_risk"]) is not bool
            or ("can_allowlist" in item and type(item["can_allowlist"]) is not bool)
            or ("manual_confirm" in item and type(item["manual_confirm"]) is not bool)):
        raise ValueError()
    for name, choices in BLOCK_EVIDENCE_ENUMS.items():
        if name not in item:
            continue
        values = item[name]
        if (not isinstance(values, list) or len(values) > 32
                or any(not isinstance(v, str) or not 1 <= len(v) <= 64 or v not in choices for v in values)):
            raise ValueError()
from miniguard.domain.models import FieldSegment
from miniguard.domain.planner import PlanBuilder
from miniguard.domain.policy import PolicySet
from miniguard.management.integrations import IntegrationManager
from miniguard.management.workspace_history import WorkspaceHistory
from miniguard.management.browser_extension import EXTENSION_ID, prepare_extension
from miniguard.management.browser_service import BrowserService
from miniguard.management.browser_engine import BrowserEngine
from miniguard.vault.accounts import AccountListStore, CustomerDictStore
from miniguard.vault.session_vault import SessionVault


class ManagementServer:
    """Each server has a separate pairing secret and expiring browser session."""

    def __init__(self, data_dir: Path, workspace: Path, *, protected: bool = True, browser_pipe_name: str | None = None, auto_prepare: bool | None = None):
        self.data_dir = data_dir
        self.workspace = workspace.resolve(strict=True)
        self.config = ConfigStore(data_dir, protected=protected)
        self.accounts = AccountListStore(data_dir / "accounts.dpapi", protected=protected)
        self.customers = CustomerDictStore(data_dir / "customers.dpapi", protected=protected)
        self.integrations = IntegrationManager(data_dir, self.workspace)
        self.audit = AuditQuery(data_dir / "logs" / "audit.jsonl")
        self.browser_engine = BrowserEngine(data_dir, self.workspace)
        self.browser_service = BrowserService(data_dir, self._browser_gate, pipe_name=browser_pipe_name)
        # Isolated/unprotected test servers never modify real browser registration.
        self.auto_prepare = protected if auto_prepare is None else auto_prepare
        self.browser_preparation: dict[str, dict] = {}
        self.engine_ready = False
        self._engine_task: asyncio.Task | None = None
        self.pairing_code = secrets.token_urlsafe(18)
        self.pairing_deadline = time.monotonic() + 600
        self.sessions: dict[str, tuple[str, float]] = {}
        self.attempts: list[float] = []
        self.origin = ""
        self.runner: web.AppRunner | None = None
        self.imports: dict[str, tuple[dict, float]] = {}
        self._protected = protected
        self.workspace_history = WorkspaceHistory(data_dir, self.workspace, protected=protected)
        self._project_store = None
        self.project_scan_result = None
        self._scan_lock = asyncio.Lock()
        self.block_records: dict[str, dict] = {}
        self.block_report_tokens: dict[str, float] = {}

    @property
    def projects(self):
        # Legacy non-project management instances may use data inside workspace.
        # ProjectStore itself rejects that unsafe arrangement when first used.
        if self._project_store is None:
            self._project_store = ProjectStore(self.data_dir, self.workspace, protected=self._protected)
        return self._project_store

    def _prune_blocks(self):
        now = time.monotonic()
        self.block_records = {k: v for k, v in self.block_records.items() if v["expires"] > now}
        self.block_report_tokens = {k: v for k, v in self.block_report_tokens.items() if v > now}

    def _clear_project_details(self):
        if self.project_scan_result is not None:
            self.project_scan_result.clear_details()
        self.block_records.clear()

    def build_app(self) -> web.Application:
        @web.middleware
        async def boundary(request, handler):
            headers = {"Cache-Control": "no-store", "X-Content-Type-Options": "nosniff",
                       "X-Frame-Options": "DENY", "Referrer-Policy": "no-referrer",
                       "Content-Security-Policy": "default-src 'self'; script-src 'self'; style-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'"}
            try:
                if not self.origin or request.headers.get("Host") != self.origin.removeprefix("http://"):
                    raise web.HTTPForbidden(text="Invalid host")
                origin = request.headers.get("Origin")
                if origin is not None and origin != self.origin:
                    raise web.HTTPForbidden(text="Invalid origin")
                if request.path == BLOCK_REPORT_PATH:
                    # A submit-only process capability, never browser cookie auth.
                    self._prune_blocks()
                    authorization = request.headers.get("Authorization", "")
                    if origin is not None or request.method != "POST" or not any(
                        secrets.compare_digest(authorization, "Bearer " + token)
                        for token in self.block_report_tokens
                    ):
                        raise web.HTTPForbidden()
                elif request.method not in ("GET", "HEAD") and origin != self.origin:
                    raise web.HTTPForbidden(text="Origin required")
                if request.path.startswith("/api/") and request.path != "/api/login":
                    session = self.sessions.get(request.cookies.get("mg_management", ""))
                    if session is None or session[1] < time.monotonic():
                        raise web.HTTPUnauthorized(text="Management login required")
                    if request.method not in ("GET", "HEAD") and not secrets.compare_digest(request.headers.get("X-CSRF-Token", ""), session[0]):
                        raise web.HTTPForbidden(text="CSRF validation failed")
                    request[CSRF_KEY] = session[0]
                response = await handler(request)
            except web.HTTPException as exc:
                response = web.json_response({"error": exc.reason, "error_code": f"http_{exc.status}", "message_params": {}}, status=exc.status)
            except ConfigConflictError:
                response = web.json_response({"error": "输入无效或配置已变化，请刷新后重试。", "error_code": "configuration_conflict", "message_params": {}}, status=400)
            except (ValueError, KeyError, TypeError):
                response = web.json_response({"error": "输入无效或配置已变化，请刷新后重试。", "error_code": "invalid_input", "message_params": {}}, status=400)
            except Exception:
                # Never stringify exceptions: they may contain configuration or plaintext.
                response = web.json_response({"error": "操作失败。请检查本地配置、服务或文件权限后重试。", "error_code": "operation_failed", "message_params": {}}, status=500)
            response.headers.update(headers)
            return response

        app = web.Application(middlewares=[boundary], client_max_size=256 * 1024)
        app.router.add_post(BLOCK_REPORT_PATH, self.report_block)
        app.router.add_get("/api/project", self.get_project)
        app.router.add_post("/api/project/workspace", self.switch_workspace)
        app.router.add_get("/api/project/history", self.get_workspace_history)
        app.router.add_delete("/api/project/history", self.remove_workspace_history)
        app.router.add_put("/api/project/ignores", self.project_ignores)
        app.router.add_post("/api/project/scan", self.scan_project)
        app.router.add_get("/api/project/scan", self.get_project_scan)
        app.router.add_get("/api/project/blocks", self.get_blocks)
        app.router.add_get("/api/project/details/{source}/{id}", self.project_detail)
        app.router.add_post("/api/project/approvals/{source}/{id}", self.project_approve)
        app.router.add_delete("/api/project/allowlist/{id}", self.project_remove)
        app.router.add_post("/api/extensions/{client}/prepare", self.extension_prepare)
        app.router.add_post("/api/extensions/{client}/retry", self.retry_browser_preparation)
        app.router.add_post("/api/integrations/{client}/component-preview", self.component_preview)
        app.router.add_post("/api/integrations/{client}/component-apply", self.component_apply)
        app.router.add_get("/", self.index)
        app.router.add_get("/static/{name}", self.static)
        app.router.add_post("/api/login", self.login)
        app.router.add_get("/api/session", self.session)
        app.router.add_post("/api/logout", self.logout)
        app.router.add_get("/api/config", self.get_config)
        app.router.add_put("/api/config", self.put_config)
        app.router.add_get("/api/dictionaries/{kind}", self.dictionary)
        app.router.add_post("/api/dictionaries/{kind}/preview", self.import_preview)
        app.router.add_post("/api/dictionaries/{kind}/apply", self.import_apply)
        app.router.add_delete("/api/dictionaries/{kind}", self.remove_word)
        app.router.add_post("/api/test", self.test_text)
        app.router.add_get("/api/integrations", self.list_integrations)
        app.router.add_post("/api/doctor", self.doctor)
        app.router.add_post("/api/integrations/{client}/preview", self.preview_integration)
        app.router.add_post("/api/integrations/{client}/apply", self.apply_integration)
        app.router.add_post("/api/integrations/{client}/launch", self.launch)
        app.router.add_post("/api/integrations/{client}/migration-preview", self.preview_migration)
        app.router.add_post("/api/integrations/{client}/migrate", self.migrate_integration)
        app.router.add_get("/api/logs", self.logs)
        app.router.add_get("/api/logs/export", self.export)
        app.router.add_get("/api/settings", self.settings)
        app.router.add_put("/api/settings", self.save_settings)
        app.router.add_post("/api/logs/clear", self.clear_logs)
        return app

    def _browser_gate(self, browser):
        item = next(x for x in self.integrations.list() if x["id"] == browser)
        return {"enabled": bool(item["enabled"] and item["configured"] and item["status"] != "conflict"),
                "revision": item.get("gate_revision", 0)}

    async def start(self, port: int = 18790) -> int:
        self.runner = web.AppRunner(self.build_app(), access_log=None)
        try:
            await asyncio.to_thread(self.browser_service.start)
            if self.auto_prepare:
                results = await asyncio.to_thread(self.integrations.ensure_browser_components)
                self.browser_preparation = {item["client_id"]: item for item in results}
            if any(x["id"] in ("chrome", "edge") and x["enabled"] and x["configured"] for x in await asyncio.to_thread(self.integrations.list)):
                self.engine_ready = (await self.browser_engine.ensure_started())["ready"]
            await self.runner.setup()
            site = web.TCPSite(self.runner, "127.0.0.1", port)
            await site.start()
            bound = site._server.sockets[0].getsockname()[1]
            self.origin = f"http://127.0.0.1:{bound}"
            self._engine_task = asyncio.create_task(self._maintain_browser_engine())
            return bound
        except BaseException:
            await self.stop()
            raise

    async def _maintain_browser_engine(self):
        while True:
            await asyncio.sleep(5)
            self._prune_blocks()
            if self.project_scan_result is not None:
                self.project_scan_result.public()  # Expire retained plaintext even without API reads.
            try:
                items = await asyncio.to_thread(self.integrations.list)
                if any(x["id"] in ("chrome", "edge") and x["enabled"] and x["configured"] for x in items):
                    self.engine_ready = (await self.browser_engine.ensure_started())["ready"]
            except Exception:
                self.engine_ready = False

    async def stop(self):
        if self._engine_task is not None:
            self._engine_task.cancel()
            try:
                await self._engine_task
            except asyncio.CancelledError:
                pass
            self._engine_task = None
        await asyncio.to_thread(self.browser_service.stop)
        await self.browser_engine.stop()
        self.engine_ready = False
        self.sessions.clear()
        self.imports.clear()
        self._clear_project_details()
        self.block_report_tokens.clear()
        if self.runner:
            await self.runner.cleanup()
            self.runner = None

    async def index(self, request):
        return web.Response(text=files("miniguard.management").joinpath("static/index.html").read_text(encoding="utf-8"), content_type="text/html")

    async def static(self, request):
        name = request.match_info["name"]
        types = {"app.js": "application/javascript", "i18n.js": "application/javascript", "app.css": "text/css"}
        if name not in types:
            raise web.HTTPNotFound()
        return web.Response(text=files("miniguard.management").joinpath("static", name).read_text(encoding="utf-8"), content_type=types[name])

    async def login(self, request):
        now = time.monotonic()
        self.attempts = [t for t in self.attempts if now - t < 60]
        if len(self.attempts) >= 5:
            raise web.HTTPTooManyRequests()
        self.attempts.append(now)
        body = await request.json()
        if now > self.pairing_deadline or not self.pairing_code or not secrets.compare_digest(str(body.get("code", "")), self.pairing_code):
            raise web.HTTPUnauthorized()
        self.pairing_code = ""
        self.sessions.clear()
        token, csrf = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
        self.sessions[token] = (csrf, now + 8 * 3600)
        response = web.json_response({"csrf": csrf})
        response.set_cookie("mg_management", token, httponly=True, samesite="Strict", path="/", max_age=8 * 3600)
        return response

    async def session(self, request):
        return web.json_response({"csrf": request[CSRF_KEY], "workspace": str(self.workspace), "service": "running"})

    async def logout(self, request):
        self.sessions.pop(request.cookies.get("mg_management", ""), None)
        self.imports.clear()
        self._clear_project_details()
        self.pairing_code = secrets.token_urlsafe(18)
        self.pairing_deadline = time.monotonic() + 600
        print(translate("management.pairing_code", code=self.pairing_code), flush=True)
        response = web.json_response({"ok": True})
        response.del_cookie("mg_management", path="/")
        return response

    async def get_config(self, request):
        from miniguard.detection.builtin_rules import BUILTIN_RULES
        config = await asyncio.to_thread(self.config.read)
        return web.json_response({**config, "builtin_rules": BUILTIN_RULES})

    async def put_config(self, request):
        body = await request.json()
        from miniguard.detection.builtin_rules import BUILTIN_RULES
        if set(body) - {"expected_version", "rules", "exceptions", "allowed_destinations", "builtin_rule_states"}:
            raise ValueError()
        if "builtin_rule_states" in body and not isinstance(body["builtin_rule_states"], dict):
            raise ValueError("Invalid built-in rule states")
        result = await asyncio.to_thread(self.config.update, **body)
        return web.json_response({**result, "builtin_rules": BUILTIN_RULES})

    def _dictionary(self, kind):
        if kind == "accounts":
            return self.accounts
        if kind == "customers":
            return self.customers
        raise ValueError()

    def _words(self, kind):
        return list(self._dictionary(kind).list_accounts())

    async def dictionary(self, request):
        kind = request.match_info["kind"]
        return web.json_response({"items": await asyncio.to_thread(self._words, kind)})

    async def import_preview(self, request):
        kind = request.match_info["kind"]
        body = await request.json()
        text = body.get("text", "")
        if not isinstance(text, str) or len(text) > 100000:
            raise ValueError()
        words = list(dict.fromkeys(line.strip() for line in text.splitlines() if line.strip()))
        if len(words) > 2000 or any(len(w) > 1000 for w in words):
            raise ValueError()
        current = await asyncio.to_thread(self._words, kind)
        added = [w for w in words if w not in current]
        self.imports = {k: v for k, v in self.imports.items() if v[1] > time.monotonic()}
        if len(self.imports) >= 20:
            raise web.HTTPTooManyRequests()
        token = secrets.token_urlsafe(24)
        self.imports[token] = ({"kind": kind, "current": current, "added": added}, time.monotonic() + 300)
        return web.json_response({"token": token, "added": added, "duplicates": len(words) - len(added)})

    async def import_apply(self, request):
        body = await request.json()
        item = self.imports.pop(body.get("token", ""), None)
        if item is None or item[1] < time.monotonic() or item[0]["kind"] != request.match_info["kind"]:
            raise ValueError()
        kind = item[0]["kind"]
        store = self._dictionary(kind)
        # One transaction for the whole preview: no partially imported list.
        def commit():
            with store._transaction():
                store._refresh()
                if list(store._accounts) != item[0]["current"]:
                    raise ValueError()
                updated = [*store._accounts, *item[0]["added"]]
                store._save_atomic(updated)
                store._accounts, store._seen = updated, set(updated)
        await asyncio.to_thread(commit)
        return web.json_response({"items": await asyncio.to_thread(self._words, kind)})

    async def remove_word(self, request):
        body = await request.json()
        removed = await asyncio.to_thread(self._dictionary(request.match_info["kind"]).remove, body["value"])
        return web.json_response({"removed": removed})

    async def test_text(self, request):
        body = await request.json()
        text = body.get("text")
        entry = body.get("entry_type", "agent_launcher")
        if not isinstance(text, str) or len(text) > 50000 or entry not in {"management_test", "agent_launcher", "serve_profile", "cursor_hook", "web_sidebar", "desktop_clipboard", "tool_egress"}:
            raise ValueError()
        def inspect():
            shared = SharedConfiguration(self.config, accounts_provider=self.accounts.list_accounts, customers_provider=self.customers.list_accounts)
            policy, pipeline = shared.snapshot(PolicySet(), entry)
            segment = FieldSegment("text", "prompt", text)
            findings = pipeline.inspect_segments((segment,))
            if body.get("rule_id"):
                findings = [f for f in findings if f.rule_id == body["rule_id"]]
            if entry in {"agent_launcher", "serve_profile", "tool_egress"}:
                snapshot = self.projects.snapshot()
                unapproved = snapshot.unapproved(findings, (segment,))
                counts = {}
                for finding in findings:
                    key = (finding.rule_id, finding.category)
                    counts[key] = counts.get(key, 0) + 1
                return {"decision": "block" if unapproved else "allow", "text": None if unapproved else text,
                        "hits": [{"rule_id": key[0], "category": key[1], "count": count} for key, count in counts.items()],
                        "actual_count": 0, "unapproved_count": len(unapproved), "policy_version": policy.version,
                        "allowlist_version": snapshot.version, "local_only": True}
            vault = SessionVault()
            try:
                plan = PlanBuilder.build(session_id="management_test", segments=(segment,), findings=findings, policy=policy, vault=vault, unattended_agent=False)
                return {"decision": plan.decision.value, "text": plan.patched_texts.get("text"), "hits": [asdict(h) for h in plan.rule_hits], "actual_count": len(plan.patches), "policy_version": policy.version, "local_only": True}
            finally:
                vault.clear_all()
        return web.json_response(await asyncio.to_thread(inspect))

    async def retry_browser_preparation(self, request):
        if await request.json() != {"confirm": True}:
            raise ValueError()
        browser = request.match_info["client"]
        result = await asyncio.to_thread(self.integrations.ensure_browser_component, browser)
        self.browser_preparation[browser] = result
        return web.json_response(result)

    async def extension_prepare(self, request):
        browser = request.match_info["client"]
        if browser not in ("chrome", "edge") or await request.json() != {"confirm": True}:
            raise ValueError()
        directory = await asyncio.to_thread(prepare_extension, self.data_dir)
        return web.json_response({"directory": str(directory), "extension_id": EXTENSION_ID,
                                  "extensions_url": "chrome://extensions/" if browser == "chrome" else "edge://extensions/",
                                  "steps": ["打开浏览器扩展管理页，开启开发者模式。", "点击加载已解压的扩展程序，选择下方目录。", "返回本管理页，将自动检测扩展，无需填写 ID。"]})

    async def list_integrations(self, request):
        items = await asyncio.to_thread(self.integrations.list)
        for item in items:
            if item["id"] in ("chrome", "edge"):
                item.update(self.browser_service.status(item["id"]))
                preparation = self.browser_preparation.get(item["id"], {})
                item["preparation_status"] = preparation.get("status")
                item["preparation_reason"] = preparation.get("reason_code")
                if preparation.get("reason_code") == "preparation_failed" and not item["configured"]:
                    item["note"] = "启动时自动配置连接失败，请检查文件或注册权限后重试。"
                item["engine_ready"] = self.engine_ready
                item["can_enable"] = item["extension_ready"] and item["configured"]
                if item["status"] != "conflict":
                    if not item["configured"]:
                        item["status"] = "component_not_prepared"
                    elif not item["extension_ready"]:
                        item["status"] = "extension_not_connected"
                        item["note"] = "未检测到扩展主动连接。请确认对应浏览器运行、扩展已更新并启用。"
                    elif item["enabled"]:
                        item["status"] = "native_connected" if self.engine_ready else "engine_unavailable"
                    else:
                        item["status"] = "extension_ready"
        return web.json_response({"items": items, "workspace": str(self.workspace)})

    async def component_preview(self, request):
        body = await request.json()
        if set(body) != {"operation"}:
            raise ValueError()
        return web.json_response(await asyncio.to_thread(self.integrations.component_preview, request.match_info["client"], body["operation"]))

    async def component_apply(self, request):
        body = await request.json()
        if set(body) != {"operation", "version", "confirm"} or body["confirm"] is not True:
            raise ValueError()
        browser = request.match_info["client"]
        result = await asyncio.to_thread(self.integrations.component_apply, browser, body["operation"], body["version"])
        gate = await asyncio.to_thread(self._browser_gate, browser)
        self.browser_service.sync_gate(browser, gate["enabled"], gate["revision"])
        return web.json_response(result)

    async def doctor(self, request):
        if await request.json() != {"confirm": True}:
            raise ValueError()
        return web.json_response(await asyncio.to_thread(self.integrations.doctor))

    async def preview_integration(self, request):
        client = request.match_info["client"]
        options = await request.json()
        if client in ("chrome", "edge"):
            if set(options) != {"enabled"}:
                raise ValueError("Extension identity is managed automatically")
            if options.get("enabled") and not self.browser_service.status(client)["extension_ready"]:
                raise web.HTTPConflict(text="Extension is not connected; install or reconnect first")
        return web.json_response(await asyncio.to_thread(self.integrations.preview, client, options))

    async def apply_integration(self, request):
        body = await request.json()
        if body.get("confirm") is not True:
            raise ValueError()
        client = request.match_info["client"]
        browser_enable = client in ("chrome", "edge") and body["options"].get("enabled") is True
        if browser_enable:
            if set(body["options"]) != {"enabled"}:
                raise ValueError("Extension identity is managed automatically")
            if not self.browser_service.status(client)["extension_ready"]:
                raise web.HTTPConflict(text="Extension is not connected; install or reconnect first")
            engine = await self.browser_engine.ensure_started()
            if not engine["ready"]:
                raise web.HTTPServiceUnavailable(text="Local browser engine is unavailable")
        result = await asyncio.to_thread(self.integrations.apply, client, body["options"], body["version"])
        if client in ("chrome", "edge"):
            gate = await asyncio.to_thread(self._browser_gate, client)
            self.browser_service.sync_gate(client, gate["enabled"], gate["revision"])
        if browser_enable:
            self.engine_ready = True
            result["engine_ready"] = True
        return web.json_response(result)

    async def preview_migration(self, request):
        if await request.json() != {}:
            raise ValueError()
        return web.json_response(await asyncio.to_thread(self.integrations.migration_preview, request.match_info["client"]))

    async def migrate_integration(self, request):
        body = await request.json()
        if not isinstance(body, dict) or set(body) != {"confirm", "version"} or body["confirm"] is not True:
            raise ValueError()
        return web.json_response(await asyncio.to_thread(self.integrations.migrate, request.match_info["client"], body["version"]))

    async def switch_workspace(self, request):
        body = await request.json()
        if (not isinstance(body, dict) or set(body) != {"workspace", "confirm"}
                or body["confirm"] is not True or not isinstance(body["workspace"], str)
                or not body["workspace"].strip()):
            raise ValueError("Explicit project selection required")
        path = Path(body["workspace"])
        if not path.is_absolute():
            raise ValueError("An absolute local project path is required")
        if self._scan_lock.locked():
            raise web.HTTPConflict(text="Project operation in progress")
        async with self._scan_lock:
            # Validate before changing live state. A failed selection leaves the
            # current project and its pending confirmations untouched.
            try:
                store = await asyncio.to_thread(ProjectStore, self.data_dir, path, self._protected)
            except OSError:
                raise ValueError("Project directory does not exist or is inaccessible") from None
            manager = IntegrationManager(self.data_dir, store.workspace)
            await asyncio.to_thread(self.workspace_history.remember, store.workspace)
            self._clear_project_details()
            self.project_scan_result = None
            # Old sessions keep their own project binding, but their submit-only
            # capabilities must not put old-project values into the new inbox.
            self.block_report_tokens.clear()
            self.imports.clear()
            self.workspace = store.workspace
            self._project_store = store
            self.integrations = manager
            # A browser engine started for the previous project keeps its own
            # session binding; future auto-starts use the new confirmed project.
            self.browser_engine.workspace = store.workspace
            return web.json_response(store.read())

    async def get_workspace_history(self, request):
        return web.json_response({"items": await asyncio.to_thread(self.workspace_history.items)})

    async def remove_workspace_history(self, request):
        body = await request.json()
        if (not isinstance(body, dict) or set(body) != {"workspace"}
                or not isinstance(body["workspace"], str)):
            raise ValueError()
        await asyncio.to_thread(self.workspace_history.remove, body["workspace"])
        return web.json_response({"items": await asyncio.to_thread(self.workspace_history.items)})

    async def get_project(self, request):
        return web.json_response(await asyncio.to_thread(self.projects.read))

    async def project_ignores(self, request):
        body = await request.json()
        if set(body) != {"patterns", "expected_version"}:
            raise ValueError()
        result = await asyncio.to_thread(self.projects.set_ignores, body["patterns"], body["expected_version"])
        return web.json_response(result)

    async def scan_project(self, request):
        if await request.json() != {"confirm": True}:
            raise ValueError()
        if self._scan_lock.locked():
            raise web.HTTPConflict()
        async with self._scan_lock:
            if self.project_scan_result is not None:
                self.project_scan_result.clear_details()
            self.project_scan_result = None
            def inspect():
                shared = SharedConfiguration(self.config, accounts_provider=self.accounts.list_accounts,
                                             customers_provider=self.customers.list_accounts)
                policy, pipeline = shared.snapshot(PolicySet(), "agent_launcher")
                return ProjectScanner(self.projects, pipeline, rule_version=policy.version).scan()
            self.project_scan_result = await asyncio.to_thread(inspect)
            return web.json_response(self.project_scan_result.public())

    async def get_project_scan(self, request):
        if self.project_scan_result is None:
            return web.json_response(None)
        result = self.project_scan_result.public()
        snapshot = await asyncio.to_thread(self.projects.snapshot)
        for item in result["findings"]:
            try:
                value = self.project_scan_result.value(item["id"])
            except KeyError:
                item["allowlisted"] = False
            else:
                item["allowlisted"] = bool(snapshot.matches(value))
        result["current_allowlist_version"] = snapshot.version
        return web.json_response(result)

    async def report_block(self, request):
        raw = await request.read()
        if len(raw) > BLOCK_REPORT_MAX_BYTES:
            raise ValueError()
        body = json.loads(raw)
        if not isinstance(body, dict) or set(body) != {"request_id", "items"}:
            raise ValueError()
        if not isinstance(body["request_id"], str) or not 1 <= len(body["request_id"]) <= 128:
            raise ValueError()
        items = body["items"]
        if not isinstance(items, list) or not 1 <= len(items) <= 64:
            raise ValueError()
        for item in items:
            _validate_block_item(item)
        if len(json.dumps(body, ensure_ascii=True).encode("utf-8")) > BLOCK_REPORT_MAX_BYTES:
            raise ValueError()
        self._prune_blocks()
        for item in items:
            # Dedup exact values across retries; preserve the highest source risk.
            existing = next((r for r in self.block_records.values() if r["value"] == item["value"]), None)
            high = item["high_risk"] or item["category"] in {"api_key", "private_key", "password"}
            # Every runtime finding is approvable with explicit confirmation;
            # weak mapping is recorded so the approval dialog demands it.
            can_allowlist = True
            manual_confirm = item.get("can_allowlist") is False
            metadata = {"rules": [item["rule_id"]], "categories": [item["category"]],
                        **{name: list(dict.fromkeys(item.get(name, []))) for name in BLOCK_EVIDENCE_ENUMS}}
            if existing:
                existing["count"] = min(existing["count"] + 1, 1000000)
                existing["high_risk"] |= high
                existing["can_allowlist"] &= can_allowlist
                existing["manual_confirm"] |= manual_confirm
                for name, values in metadata.items():
                    for value in values:
                        if value not in existing[name]:
                            existing[name].append(value)
                continue
            if len(self.block_records) >= 128:
                self.block_records.pop(next(iter(self.block_records)))
            record_id = secrets.token_hex(16)
            self.block_records[record_id] = {**item, **metadata, "id": record_id, "request_id": body["request_id"],
                "can_allowlist": can_allowlist,
                "manual_confirm": manual_confirm,
                "high_risk": high, "count": 1, "expires": time.monotonic() + 900,
                "created_at": datetime.now(timezone.utc).isoformat()}
        return web.json_response({"ok": True})

    async def get_blocks(self, request):
        self._prune_blocks()
        return web.json_response({"items": [{**{k: v for k, v in r.items() if k not in {"value", "expires"}},
                                             "preview": "[redacted]"} for r in self.block_records.values()],
                                  "details_ttl_seconds": 900})

    def _project_item(self, source, item_id):
        if source == "scan" and self.project_scan_result is not None:
            item = next((f for f in self.project_scan_result.findings if f["id"] == item_id), None)
            if item is not None:
                return self.project_scan_result.value(item_id), item
        elif source == "block":
            self._prune_blocks()
            item = self.block_records.get(item_id)
            if item is not None:
                return item["value"], item
        raise web.HTTPGone()

    async def project_detail(self, request):
        try:
            value, _ = self._project_item(request.match_info["source"], request.match_info["id"])
        except KeyError:
            raise web.HTTPGone()
        return web.json_response({"value": value})

    async def project_approve(self, request):
        body = await request.json()
        if set(body) != {"reason", "expected_version", "confirm_high_risk"} or type(body["confirm_high_risk"]) is not bool:
            raise ValueError()
        try:
            value, item = self._project_item(request.match_info["source"], request.match_info["id"])
        except KeyError:
            raise web.HTTPGone()
        # Every finding can be approved, but weakly mapped spans (decoded
        # content, header-only private keys, non-authorizable ranges) require
        # the same explicit confirmation as high-risk credentials.
        high = (item.get("high_risk", False) or item.get("risk") == "block" or item.get("manual_confirm", False)
                or bool(set(item.get("categories", [])) & {"api_key", "private_key", "password"}))
        if high and not body["confirm_high_risk"]:
            raise ValueError()
        result = await asyncio.to_thread(self.projects.add, value, body["reason"], body["expected_version"], body["confirm_high_risk"])
        return web.json_response(result)

    async def project_remove(self, request):
        body = await request.json()
        if set(body) != {"expected_version"}:
            raise ValueError()
        return web.json_response(await asyncio.to_thread(self.projects.remove, request.match_info["id"], body["expected_version"]))

    async def launch(self, request):
        if self._scan_lock.locked():
            raise web.HTTPConflict(text="Project operation in progress")
        async with self._scan_lock:
            return await self._launch_project(request)

    async def _launch_project(self, request):
        body = await request.json()
        if (set(body) != {"confirm", "preflight", "acknowledge_risk"} or body["confirm"] is not True
                or body["acknowledge_risk"] is not True or body["preflight"] not in {"scan", "skip"}):
            raise ValueError()
        # Identity must be established even when the user explicitly skips scanning.
        await asyncio.to_thread(self.projects.read)
        if body["preflight"] == "scan" and self.project_scan_result is None:
            raise ValueError()
        self._prune_blocks()
        if len(self.block_report_tokens) >= 32:
            raise web.HTTPTooManyRequests()
        token = secrets.token_urlsafe(32)
        self.block_report_tokens[token] = time.monotonic() + 8 * 3600
        try:
            result = await asyncio.to_thread(self.integrations.launch, request.match_info["client"],
                block_report_url=self.origin + BLOCK_REPORT_PATH, block_report_token=token, skip_preflight=True)
        except BaseException:
            self.block_report_tokens.pop(token, None)
            raise
        return web.json_response(result)

    def _filters(self, request):
        allowed = {"start_time", "end_time", "entry_type", "rule_id", "processing_result", "delivery_status"}
        return {k: v for k, v in request.query.items() if k in allowed and v}

    async def logs(self, request):
        result = await asyncio.to_thread(self.audit.query, self._filters(request), offset=int(request.query.get("offset", "0")), limit=int(request.query.get("limit", "50")))
        return web.json_response(result)

    async def export(self, request):
        result = await asyncio.to_thread(self.audit.export, self._filters(request))
        return web.Response(text=json.dumps(result, ensure_ascii=False, indent=2), content_type="application/json", headers={"Content-Disposition": 'attachment; filename="miniguard-audit.json"'})

    async def settings(self, request):
        return web.json_response({"audit": await asyncio.to_thread(self.audit.settings), "workspace": str(self.workspace), "service": "running"})

    async def save_settings(self, request):
        body = await request.json()
        if set(body) - {"max_bytes", "backup_count", "retention_days"}:
            raise ValueError()
        return web.json_response(await asyncio.to_thread(self.audit.update_settings, **body))

    async def clear_logs(self, request):
        if await request.json() != {"confirm": "CLEAR"}:
            raise ValueError()
        return web.json_response(await asyncio.to_thread(self.audit.clear))
