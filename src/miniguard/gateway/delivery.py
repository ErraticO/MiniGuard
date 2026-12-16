"""Outbound delivery client with credential injection and SSE frame streaming."""

from __future__ import annotations

import json
from typing import AsyncIterator, Callable
from urllib.parse import urlencode, urlparse

import aiohttp
from aiohttp import web

from miniguard.adapters.openai_responses import inspect_response_tool_call


class UpstreamDeliveryError(RuntimeError):
    """Raised when outbound delivery fails before completion."""

    def __init__(self, message: str, *, uncertain_delivery: bool = False) -> None:
        super().__init__(message)
        self.uncertain_delivery = uncertain_delivery


def build_upstream_headers(
    incoming_headers: dict[str, str],
    *,
    upstream_api_key: str,
    header_name: str = "Authorization",
    bearer: bool = True,
) -> dict[str, str]:
    """Filter hop-by-hop headers and inject local DPAPI-managed upstream credential."""
    excluded = {
        "host",
        "content-length",
        "content-encoding",  # aiohttp decodes incoming bodies; rebuilt JSON is uncompressed.
        "connection",
        "transfer-encoding",
        "authorization",
        "x-api-key",
        "accept-encoding",
    }
    headers = {
        k: v
        for k, v in incoming_headers.items()
        if k.lower() not in excluded
    }
    headers["Content-Type"] = "application/json"
    if bearer:
        headers[header_name] = f"Bearer {upstream_api_key}"
    else:
        headers[header_name] = upstream_api_key
    return headers


class UpstreamForwarder:
    """Forwards released payloads upstream without cross-host redirects."""

    def __init__(
        self,
        *,
        upstream_base_url: str,
        upstream_api_key_provider: Callable[[str], str | None],
        timeout_seconds: float = 120.0,
        codex_subscription: bool = False,
        claude_subscription: bool = False,
    ) -> None:
        self.upstream_base_url = upstream_base_url.rstrip("/")
        self.upstream_api_key_provider = upstream_api_key_provider
        self.timeout_seconds = timeout_seconds
        self.codex_subscription = codex_subscription
        self.claude_subscription = claude_subscription
        if codex_subscription and claude_subscription:
            raise ValueError("Only one subscription transport can be active")
        if claude_subscription and self.upstream_base_url != "https://api.anthropic.com":
            raise ValueError("Claude subscription credentials require the fixed official upstream")
        if codex_subscription and self.upstream_base_url != "https://chatgpt.com/backend-api/codex":
            raise ValueError("Codex subscription credentials require the fixed official upstream")

    def destination_host(self) -> str:
        parsed = urlparse(self.upstream_base_url)
        return (parsed.netloc or parsed.path).lower()

    def target_url(self, path: str) -> str:
        clean_path = path if path.startswith("/") else f"/{path}"
        if clean_path.startswith("/anthropic/"):
            clean_path = clean_path[len("/anthropic") :]
        if self.upstream_base_url.endswith("/v1") and clean_path.startswith("/v1/"):
            clean_path = clean_path[3:]
        return f"{self.upstream_base_url}{clean_path}"

    async def forward(
        self,
        *,
        path: str,
        body_bytes: bytes,
        incoming_headers: dict[str, str],
        client_request: web.Request,
        guard_tool_calls: bool = True,
        auth_scheme: str = "openai",
        method: str = "POST",
    ) -> tuple[web.StreamResponse, int, list[str]]:
        """Forward released JSON bytes upstream and stream JSON or SSE back to client."""
        host = self.destination_host()
        if self.codex_subscription or self.claude_subscription:
            # The official CLI owns OAuth acquisition/refresh. Never read stored tokens.
            authorization = client_request.headers.get("Authorization", "")
            api_key = authorization.removeprefix("Bearer ") if authorization.startswith("Bearer ") else None
        else:
            api_key = self.upstream_api_key_provider(host)
        if not api_key:
            raise UpstreamDeliveryError(
                f"No upstream API key configured for destination host '{host}'",
                uncertain_delivery=False,
            )

        if self.claude_subscription:
            if method != "POST" or path.split("?", 1)[0] not in {
                "/v1/messages", "/anthropic/v1/messages", "/anthropic/messages",
            }:
                raise UpstreamDeliveryError("Unsupported Claude subscription endpoint")
            headers = build_upstream_headers(incoming_headers, upstream_api_key=api_key)
        elif auth_scheme == "anthropic":
            headers = build_upstream_headers(
                incoming_headers,
                upstream_api_key=api_key,
                header_name="x-api-key",
                bearer=False,
            )
        else:
            headers = build_upstream_headers(incoming_headers, upstream_api_key=api_key)
        for name in list(headers):
            if name.lower() == "x-miniguard-session":
                del headers[name]
        subscription_path = "/models" if method == "GET" else "/responses"
        if self.codex_subscription and method == "GET":
            version = client_request.query.get("client_version")
            if version:
                subscription_path += "?" + urlencode({"client_version": version})
        if self.claude_subscription:
            # Preserve only the SDK's beta query switch, not arbitrary URL values.
            beta = client_request.query.get("beta")
            path = "/v1/messages" + ("?beta=true" if beta == "true" else "")
        url = self.target_url(subscription_path if self.codex_subscription else path)
        timeout = aiohttp.ClientTimeout(total=self.timeout_seconds)
        tool_warnings: list[str] = []

        async with aiohttp.ClientSession(
            timeout=timeout,
            connector=aiohttp.TCPConnector(force_close=True),
        ) as session:
            try:
                async with session.request(
                    method, url,
                    data=body_bytes,
                    headers=headers,
                    allow_redirects=False,
                ) as resp:
                    content_type = resp.headers.get("Content-Type", "application/json")
                    is_sse = "text/event-stream" in content_type.lower()

                    if not is_sse:
                        raw_resp = await resp.read()
                        out = web.Response(
                            status=resp.status,
                            body=raw_resp,
                            content_type=resp.content_type or "application/json",
                        )
                        return out, len(body_bytes), tool_warnings

                    stream_resp = web.StreamResponse(
                        status=resp.status,
                        headers={
                            "Content-Type": "text/event-stream; charset=utf-8",
                            "Cache-Control": "no-cache",
                        },
                    )
                    await stream_resp.prepare(client_request)

                    async for frame in _iter_sse_frames(resp.content):
                        if guard_tool_calls:
                            warn = _check_sse_frame_for_dangerous_tool_call(frame)
                            if warn:
                                tool_warnings.append(warn)
                        await stream_resp.write(frame)

                    await stream_resp.write_eof()
                    return stream_resp, len(body_bytes), tool_warnings
            except aiohttp.ClientError as exc:
                raise UpstreamDeliveryError(
                    f"Upstream connection error: {exc}",
                    uncertain_delivery=True,
                ) from exc


async def _iter_sse_frames(content: aiohttp.StreamReader) -> AsyncIterator[bytes]:
    """Buffer SSE bytes cleanly along double-newline event frame boundaries."""
    buffer = bytearray()
    async for chunk in content.iter_chunked(4096):
        buffer.extend(chunk)
        while True:
            sep_idx = buffer.find(b"\n\n")
            crlf_idx = buffer.find(b"\r\n\r\n")
            if sep_idx == -1 and crlf_idx == -1:
                break
            if crlf_idx != -1 and (sep_idx == -1 or crlf_idx < sep_idx):
                cut = crlf_idx + 4
            else:
                cut = sep_idx + 2
            frame = bytes(buffer[:cut])
            del buffer[:cut]
            yield frame
    if buffer:
        yield bytes(buffer)


def _check_sse_frame_for_dangerous_tool_call(frame: bytes) -> str | None:
    try:
        text = frame.decode("utf-8", errors="ignore")
    except Exception:
        return None
    for line in text.splitlines():
        if not line.startswith("data:"):
            continue
        data_part = line[5:].strip()
        if not data_part or data_part == "[DONE]":
            continue
        try:
            obj = json.loads(data_part)
        except Exception:
            continue
        if isinstance(obj, dict):
            item = obj.get("item")
            if isinstance(item, dict) and item.get("type") == "function_call":
                return inspect_response_tool_call(
                    str(item.get("name", "")),
                    str(item.get("arguments", "")),
                )
            if obj.get("type") == "response.output_item.done" and isinstance(item, dict):
                return inspect_response_tool_call(
                    str(item.get("name", "")),
                    str(item.get("arguments", "")),
                )
            content_block = obj.get("content_block")
            if (
                obj.get("type") == "content_block_start"
                and isinstance(content_block, dict)
                and content_block.get("type") == "tool_use"
            ):
                return inspect_response_tool_call(
                    str(content_block.get("name", "")),
                    json.dumps(content_block.get("input", {}), ensure_ascii=False),
                )
    return None
