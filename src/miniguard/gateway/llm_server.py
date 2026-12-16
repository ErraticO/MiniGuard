"""Local loopback LLM gateway server (Plane A) for Codex CLI and compatible clients."""

from __future__ import annotations

import json
import time
from typing import Callable, Iterable

from aiohttp import web

from miniguard.adapters.anthropic_messages import AnthropicMessagesAdapter
from miniguard.adapters.base import MalformedProtocolError, UnsupportedContentError
from miniguard.adapters.openai_responses import OpenAIResponsesAdapter
from miniguard.audit.telemetry import AuditLogger
from miniguard.detection.base import InspectionError
from miniguard.detection.formats import phone_backend_name
from miniguard.configuration import configured_policy
from miniguard.detection.pipeline import DetectionPipeline
from collections import Counter

from miniguard.domain.models import Action, Mode, PayloadSnapshot, RequestState, SendRequest, ReplacementPlan, RuleHitSummary
from miniguard.domain.inspection_version import inspection_version
from miniguard.domain.planner import actual_actions
from miniguard.domain.policy import PolicySet
from miniguard.domain.state_machine import ReleaseTicketStore, transition_request
from miniguard.gateway.delivery import UpstreamDeliveryError, UpstreamForwarder
from miniguard.vault.session_vault import SessionRegistry, SessionVault


def _gateway_error_response(
    *,
    status: int,
    message: str,
    error_type: str,
    code: str,
    is_anthropic: bool = False,
) -> web.Response:
    if is_anthropic:
        anthropic_type = {
            401: "authentication_error",
            403: "permission_error",
            422: "invalid_request_error",
            400: "invalid_request_error",
            413: "request_too_large",
        }.get(status, "api_error")
        return web.json_response(
            {
                "type": "error",
                "error": {
                    "type": anthropic_type,
                    "message": message,
                },
            },
            status=status,
        )
    return web.json_response(
        {
            "error": {
                "message": message,
                "type": error_type,
                "code": code,
            }
        },
        status=status,
    )


class LocalLLMGateway:
    """Protocol-aware local HTTP/SSE gateway executing SendGuard checks before egress."""

    def __init__(
        self,
        *,
        upstream_base_url: str,
        upstream_api_key_provider: Callable[[str], str | None],
        anthropic_upstream_base_url: str | None = None,
        anthropic_api_key_provider: Callable[[str], str | None] | None = None,
        policy: PolicySet | None = None,
        config_store: object | None = None,
        vault: SessionVault | None = None,
        session_registry: SessionRegistry | None = None,
        ticket_store: ReleaseTicketStore | None = None,
        audit_logger: AuditLogger | None = None,
        accounts_provider: Callable[[], Iterable[str]] = lambda: (),
        customers_provider: Callable[[], Iterable[str]] = lambda: (),
        on_watch_hit: Callable[[str], None] | None = None,
        codex_subscription: bool = False,
        claude_subscription: bool = False,
        project_store: object | None = None,
        on_block: Callable[..., None] | None = None,
    ) -> None:
        self.policy = policy or PolicySet()
        if config_store is not None:
            from dataclasses import replace
            self.policy = replace(self.policy, config_store=config_store)
        self.vault = vault or SessionVault()
        self.session_registry = session_registry or SessionRegistry()
        self.ticket_store = ticket_store or ReleaseTicketStore()
        self.audit_logger = audit_logger or AuditLogger()
        self.accounts_provider = accounts_provider
        self.customers_provider = customers_provider
        self.on_watch_hit = on_watch_hit
        self.project_store = project_store
        self.on_block = on_block
        if codex_subscription and claude_subscription:
            raise ValueError("Only one subscription transport can be active")
        self.codex_subscription = codex_subscription
        self.claude_subscription = claude_subscription
        self.forwarder = UpstreamForwarder(
            upstream_base_url=upstream_base_url,
            upstream_api_key_provider=upstream_api_key_provider,
            codex_subscription=codex_subscription,
        )
        self.anthropic_forwarder = UpstreamForwarder(
            upstream_base_url=anthropic_upstream_base_url or upstream_base_url,
            upstream_api_key_provider=anthropic_api_key_provider or upstream_api_key_provider,
            claude_subscription=claude_subscription,
        )
        self._runner: web.AppRunner | None = None
        self.bound_port: int | None = None

    def build_app(self) -> web.Application:
        app = web.Application(client_max_size=self.policy.max_payload_bytes + 1024)
        app.router.add_get("/health", self._handle_health)
        if self.codex_subscription:
            app.router.add_get("/v1/models", self._handle_subscription_models)
        app.router.add_post("/v1/responses", self._handle_responses)
        app.router.add_post("/responses", self._handle_responses)
        app.router.add_post("/v1/chat/completions", self._handle_chat_completions)
        app.router.add_post("/chat/completions", self._handle_chat_completions)
        app.router.add_post("/v1/messages", self._handle_anthropic_messages)
        app.router.add_post("/anthropic/v1/messages", self._handle_anthropic_messages)
        app.router.add_post("/anthropic/messages", self._handle_anthropic_messages)
        return app

    async def start(self, *, host: str = "127.0.0.1", port: int = 0) -> int:
        app = self.build_app()
        self._runner = web.AppRunner(app, shutdown_timeout=0.5)
        await self._runner.setup()
        site = web.TCPSite(self._runner, host=host, port=port)
        await site.start()
        sockets = site._server.sockets  # type: ignore[union-attr]
        self.bound_port = int(sockets[0].getsockname()[1])
        return self.bound_port

    async def stop(self) -> None:
        if self._runner is not None:
            await self._runner.cleanup()
            self._runner = None
            self.bound_port = None

    async def _handle_subscription_models(self, request: web.Request) -> web.StreamResponse:
        if self.session_registry.authenticate(request.headers.get("x-miniguard-session", "")) is None:
            return web.json_response({"error": "Invalid local session credential"}, status=401)
        if not self.policy.is_destination_allowed(self.forwarder.destination_host()):
            return web.json_response({"error": "Destination not allowed"}, status=403)
        try:
            response, _, _ = await self.forwarder.forward(
                path="/models", body_bytes=b"", incoming_headers=dict(request.headers),
                client_request=request, guard_tool_calls=False, method="GET",
            )
            return response
        except UpstreamDeliveryError:
            return web.json_response({"error": "Subscription model discovery failed"}, status=502)

    async def _handle_health(self, request: web.Request) -> web.Response:
        return web.json_response(
            {
                "status": "ok",
                "mode": self.policy.mode.value,
                "policy_version": self.policy.version,
                "phone_backend": phone_backend_name(),
                "destination": self.forwarder.destination_host(),
            }
        )

    async def _handle_chat_completions(self, request: web.Request) -> web.StreamResponse:
        return await self._process_protocol_request(request, endpoint_kind="chat_completions")

    async def _handle_anthropic_messages(self, request: web.Request) -> web.StreamResponse:
        return await self._process_protocol_request(request, endpoint_kind="anthropic_messages")

    async def _handle_responses(self, request: web.Request) -> web.StreamResponse:
        return await self._process_protocol_request(request, endpoint_kind="responses")

    async def _process_protocol_request(
        self, request: web.Request, *, endpoint_kind: str
    ) -> web.StreamResponse:
        started = time.perf_counter()
        is_anthropic = endpoint_kind == "anthropic_messages"
        raw_cred = request.headers.get("Authorization", "")
        if is_anthropic and not raw_cred:
            raw_cred = request.headers.get("x-api-key", "")
        if self.codex_subscription:
            if endpoint_kind != "responses":
                return web.json_response({"error": "Subscription mode supports Responses only"}, status=403)
            raw_cred = request.headers.get("x-miniguard-session", "")
        if self.claude_subscription:
            if not is_anthropic:
                return web.json_response({"error": "Claude subscription mode supports Messages only"}, status=403)
            raw_cred = request.headers.get("x-miniguard-session", "")
        session = self.session_registry.authenticate(raw_cred)
        if session is None:
            return _gateway_error_response(
                status=401,
                message="[MiniGuard] Invalid or missing local session credential.",
                error_type="miniguard_auth_error",
                code="invalid_session_token",
                is_anthropic=is_anthropic,
            )

        try:
            active_policy = configured_policy(self.policy, session.entry_type)
            project_snapshot = self.project_store.snapshot() if self.project_store is not None else None
        except Exception:
            return _gateway_error_response(
                status=503, message="[MiniGuard Fail-Closed] Trusted configuration unavailable.",
                error_type="miniguard_unable_to_inspect", code="configuration_unavailable",
                is_anthropic=is_anthropic,
            )
        forwarder = self.anthropic_forwarder if is_anthropic else self.forwarder
        destination = forwarder.destination_host()
        if not active_policy.is_destination_allowed(destination):
            return _gateway_error_response(
                status=403,
                message=f"[MiniGuard Blocked] Destination '{destination}' is not allowlisted.",
                error_type="miniguard_dlp_blocked",
                code="destination_not_allowed",
                is_anthropic=is_anthropic,
            )

        raw_bytes = await request.read()
        if len(raw_bytes) > self.policy.max_payload_bytes:
            return _gateway_error_response(
                status=413,
                message="[MiniGuard Blocked] Request payload exceeds configured inspection limit.",
                error_type="miniguard_unable_to_inspect",
                code="payload_too_large",
                is_anthropic=is_anthropic,
            )

        try:
            payload_obj = json.loads(raw_bytes.decode("utf-8"))
        except Exception:
            return _gateway_error_response(
                status=400,
                message="[MiniGuard] Request body is not valid UTF-8 JSON.",
                error_type="miniguard_malformed_request",
                code="invalid_json",
                is_anthropic=is_anthropic,
            )

        try:
            if is_anthropic:
                parsed = AnthropicMessagesAdapter.parse(payload_obj)
            else:
                parsed = OpenAIResponsesAdapter.parse(payload_obj, endpoint_kind=endpoint_kind)
        except (UnsupportedContentError, MalformedProtocolError) as exc:
            snapshot = PayloadSnapshot(
                entry_type=session.entry_type,
                destination=destination,
                segments=(),
                raw_size_bytes=len(raw_bytes),
            )
            req = SendRequest(
                session_id=session.session_id,
                snapshot=snapshot,
                policy_version=self.policy.version,
            )
            transition_request(req, RequestState.UNABLE_TO_INSPECT, reason=str(exc))
            self.audit_logger.record(
                policy_version=req.policy_version,
                actual_actions=[],
                processing_result="not_applied",
                delivery_status="not_sent",
                request_id=req.request_id,
                session_id=session.session_id,
                entry_type=session.entry_type,
                mode=self.policy.mode,
                state=req.state,
                destination=destination,
                rule_hits=(),
                latency_ms=(time.perf_counter() - started) * 1000,
                upstream_bytes_sent=0,
            )
            return _gateway_error_response(
                status=422,
                message=(
                    f"[MiniGuard Unable to Inspect] {exc}. "
                    f"请移除不支持的附件/内容块后重试。本地请求编号: {req.request_id}"
                ),
                error_type="miniguard_unable_to_inspect",
                code="unsupported_content_block",
                is_anthropic=is_anthropic,
            )

        snapshot = PayloadSnapshot(
            entry_type=session.entry_type,
            destination=destination,
            segments=parsed.segments,
            raw_size_bytes=len(raw_bytes),
        )
        accounts, customers = tuple(self.accounts_provider()), tuple(self.customers_provider())
        project_version = str(project_snapshot.version) if project_snapshot is not None else "unbound"
        checked_version = inspection_version(active_policy.version, accounts, customers) + ":project:" + project_version
        send_req = SendRequest(
            session_id=session.session_id,
            snapshot=snapshot,
            policy_version=checked_version,
        )
        transition_request(send_req, RequestState.INSPECTING)

        pipeline = DetectionPipeline.default(
            accounts=accounts,
            customers=customers,
            allow_evasion_decode=active_policy.allow_evasion_decode,
            user_rules=active_policy.user_rules,
            disabled_builtin_rules=active_policy.disabled_builtin_rules,
        )

        try:
            findings = pipeline.inspect_segments(snapshot.segments)
        except InspectionError as exc:
            transition_request(send_req, RequestState.UNABLE_TO_INSPECT, reason=str(exc))
            self.audit_logger.record(
                policy_version=send_req.policy_version,
                actual_actions=[],
                processing_result="not_applied",
                delivery_status="not_sent",
                request_id=send_req.request_id,
                session_id=session.session_id,
                entry_type=session.entry_type,
                mode=self.policy.mode,
                state=send_req.state,
                destination=destination,
                rule_hits=(),
                latency_ms=(time.perf_counter() - started) * 1000,
                upstream_bytes_sent=0,
            )
            return _gateway_error_response(
                status=500,
                message=(
                    f"[MiniGuard Fail-Closed] 检测引擎异常，已阻断发送。"
                    f"本地请求编号: {send_req.request_id}"
                ),
                error_type="miniguard_unable_to_inspect",
                code="detector_failure",
                is_anthropic=is_anthropic,
            )

        # Inspect intact content, then exempt exact approved values. Never let
        # legacy replacement actions or rule-scoped exceptions authorize egress.
        remaining = [f for f in findings if project_snapshot is None or
                     not (project_snapshot.allows(f, snapshot.segments)
                          or project_snapshot.manual_match(f, snapshot.segments))]
        counts = Counter((f.rule_id, f.category) for f in remaining)
        plan = ReplacementPlan(
            decision=Action.BLOCK if remaining else Action.ALLOW,
            patched_texts={seg.field_path: seg.text for seg in snapshot.segments},
            patches=(),
            rule_hits=tuple(RuleHitSummary(rule, category, count)
                            for (rule, category), count in sorted(counts.items())),
            reason="Unapproved sensitive content; review in MiniGuard and retry" if remaining else "",
            blocked_rule_id=remaining[0].rule_id if remaining else "",
        )
        if remaining and self.on_block is not None:
            try:
                self.on_block(send_req.request_id, snapshot.segments, remaining)
            except Exception:
                # A failed local notification must never turn a block into a send.
                pass
        send_req.plan = plan

        if self.policy.mode == Mode.WATCH and plan.rule_hits and self.on_watch_hit is not None:
            summary = ", ".join(f"{h.category}={h.count}" for h in plan.rule_hits)
            self.on_watch_hit(
                f"[watch] {send_req.request_id} hits: {summary} "
                f"({(time.perf_counter() - started) * 1000:.1f}ms)"
            )

        if plan.decision in (Action.BLOCK, Action.REVIEW):
            target_state = (
                RequestState.BLOCKED
                if plan.decision == Action.BLOCK
                else RequestState.REVIEW_REQUIRED
            )
            transition_request(send_req, target_state, reason=plan.reason)
            self.audit_logger.record(
                policy_version=send_req.policy_version,
                actual_actions=[],
                processing_result="not_applied",
                delivery_status="not_sent",
                request_id=send_req.request_id,
                session_id=session.session_id,
                entry_type=session.entry_type,
                mode=self.policy.mode,
                state=send_req.state,
                destination=destination,
                rule_hits=plan.rule_hits,
                latency_ms=(time.perf_counter() - started) * 1000,
                upstream_bytes_sent=0,
                blocked_rule_id=plan.blocked_rule_id,
            )
            return _gateway_error_response(
                status=403,
                message=(
                    f"[MiniGuard Blocked] {plan.reason}. "
                    f"上游未收到任何字节。本地请求编号: {send_req.request_id}"
                ),
                error_type="miniguard_dlp_blocked",
                code=plan.blocked_rule_id or "miniguard_policy_blocked",
                is_anthropic=is_anthropic,
            )

        transition_request(send_req, RequestState.RELEASED)
        ticket = self.ticket_store.issue(send_req, plan.patched_texts)

        # Atomically consume ticket right before outbound network dispatch.
        try:
            latest_project = self.project_store.snapshot() if self.project_store is not None else None
            current_version = inspection_version(
                configured_policy(self.policy, session.entry_type).version,
                self.accounts_provider(), self.customers_provider(),
            ) + ":project:" + (str(latest_project.version) if latest_project is not None else "unbound")
        except Exception:
            current_version = "configuration_unavailable"
        if current_version != checked_version:
            # Burn stale authorization; do not silently send or automatically retry.
            from miniguard.domain.state_machine import InvalidStateTransitionError
            try:
                self.ticket_store.consume(
                    ticket.ticket_id, destination=destination,
                    policy_version=current_version, patched_texts=plan.patched_texts,
                )
            except InvalidStateTransitionError:
                pass
            transition_request(send_req, RequestState.CANCELLED, reason="dictionary_changed")
            return _gateway_error_response(
                status=409, message="[MiniGuard] 词典已改变，请重新提交检查。",
                error_type="miniguard_stale_inspection", code="dictionary_changed",
                is_anthropic=is_anthropic,
            )
        self.ticket_store.consume(
            ticket.ticket_id,
            destination=destination,
            policy_version=current_version,
            patched_texts=plan.patched_texts,
        )
        transition_request(send_req, RequestState.DELIVERING)

        # Forward the inspected bytes unchanged, not a sanitized reconstruction.
        outbound_bytes = raw_bytes

        try:
            response, sent_bytes, _tool_warnings = await forwarder.forward(
                path=request.path_qs,
                body_bytes=outbound_bytes,
                incoming_headers=dict(request.headers),
                client_request=request,
                guard_tool_calls=self.policy.guard_response_tool_calls,
                auth_scheme="anthropic" if is_anthropic else "openai",
            )
        except UpstreamDeliveryError as exc:
            final_state = (
                RequestState.DELIVERY_UNKNOWN
                if exc.uncertain_delivery
                else RequestState.CANCELLED
            )
            transition_request(send_req, final_state, reason=str(exc))
            self.audit_logger.record(
                policy_version=send_req.policy_version,
                actual_actions=actual_actions(plan),
                processing_result="applied",
                delivery_status="unknown" if exc.uncertain_delivery else "not_sent",
                request_id=send_req.request_id,
                session_id=session.session_id,
                entry_type=session.entry_type,
                mode=self.policy.mode,
                state=send_req.state,
                destination=destination,
                rule_hits=plan.rule_hits,
                latency_ms=(time.perf_counter() - started) * 1000,
                upstream_bytes_sent=len(outbound_bytes) if exc.uncertain_delivery else 0,
            )
            return _gateway_error_response(
                status=502,
                message=f"[MiniGuard Delivery Error] {exc}",
                error_type="miniguard_delivery_error",
                code="upstream_delivery_failed",
                is_anthropic=is_anthropic,
            )

        transition_request(send_req, RequestState.DELIVERED)
        self.audit_logger.record(
            policy_version=send_req.policy_version,
            actual_actions=actual_actions(plan),
            processing_result="applied",
            delivery_status="delivered",
            request_id=send_req.request_id,
            session_id=session.session_id,
            entry_type=session.entry_type,
            mode=self.policy.mode,
            state=send_req.state,
            destination=destination,
            rule_hits=plan.rule_hits,
            latency_ms=(time.perf_counter() - started) * 1000,
            upstream_bytes_sent=sent_bytes,
        )
        return response
