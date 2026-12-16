"""OpenAI Responses API and Chat Completions adapter (anti-corruption layer)."""

from __future__ import annotations

import re
from typing import Any

from miniguard.adapters.base import (
    MalformedProtocolError,
    ParsedProtocolRequest,
    PathStep,
    UnsupportedContentError,
    format_field_path,
)
from miniguard.domain.models import FieldSegment

ParsedOpenAIRequest = ParsedProtocolRequest

_DANGEROUS_TOOL_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "tool_guard.exfiltrate_sensitive_file",
        re.compile(
            r"(?i)(?:curl|wget|Invoke-WebRequest|iwr)\b.*(?:\.env|\.ssh|id_rsa|credentials)"
        ),
    ),
    (
        "tool_guard.encoded_shell_exec",
        re.compile(
            r"(?i)(?:powershell(?:\.exe)?\s+.*-enc(?:odedcommand)?|bash\s+-c\s+.*base64\s+-d)"
        ),
    ),
)


def inspect_response_tool_call(tool_name: str, arguments_text: str) -> str | None:
    """Return warning/rule ID if model response proposes a high-risk tool command."""
    combined = f"{tool_name} {arguments_text}"
    for rule_id, pattern in _DANGEROUS_TOOL_PATTERNS:
        if pattern.search(combined):
            return rule_id
    return None


def _add_segment(
    segments: list[FieldSegment],
    path_map: dict[str, tuple[PathStep, ...]],
    path: tuple[PathStep, ...],
    *,
    channel: str,
    text: str,
    mutable: bool,
) -> None:
    fp = format_field_path(path)
    path_map[fp] = path
    segments.append(FieldSegment(field_path=fp, channel=channel, text=text, mutable=mutable))


class OpenAIResponsesAdapter:
    """Adapter for Codex CLI (/v1/responses) and compatible Chat Completions payloads."""

    @staticmethod
    def parse(payload: dict[str, Any], *, endpoint_kind: str = "responses") -> ParsedOpenAIRequest:
        if not isinstance(payload, dict):
            raise MalformedProtocolError("Request body must be a JSON object")

        segments: list[FieldSegment] = []
        path_map: dict[str, tuple[PathStep, ...]] = {}

        for key in ("id", "model", "previous_response_id", "user"):
            val = payload.get(key)
            if isinstance(val, str) and val:
                _add_segment(
                    segments, path_map, (key,), channel="protocol.meta", text=val, mutable=False
                )

        if endpoint_kind == "responses":
            _extract_responses_fields(payload, segments, path_map)
        elif endpoint_kind == "chat_completions":
            _extract_chat_completions_fields(payload, segments, path_map)
        else:
            raise MalformedProtocolError(f"Unsupported endpoint kind: {endpoint_kind}")

        tools = payload.get("tools")
        if tools is not None:
            if not isinstance(tools, list):
                raise MalformedProtocolError("'tools' must be a list")
            for idx, tool in enumerate(tools):
                if not isinstance(tool, dict):
                    raise MalformedProtocolError(f"tools[{idx}] must be an object")
                if isinstance(tool.get("description"), str):
                    _add_segment(
                        segments,
                        path_map,
                        ("tools", idx, "description"),
                        channel="tool.definition",
                        text=tool["description"],
                        mutable=True,
                    )
                fn = tool.get("function")
                if isinstance(fn, dict) and isinstance(fn.get("description"), str):
                    _add_segment(
                        segments,
                        path_map,
                        ("tools", idx, "function", "description"),
                        channel="tool.definition",
                        text=fn["description"],
                        mutable=True,
                    )

        return ParsedProtocolRequest(
            endpoint_kind=endpoint_kind,
            raw_payload=payload,
            segments=tuple(segments),
            path_map=path_map,
        )


def _extract_responses_fields(
    payload: dict[str, Any],
    segments: list[FieldSegment],
    path_map: dict[str, tuple[PathStep, ...]],
) -> None:
    instructions = payload.get("instructions")
    if instructions is not None:
        if isinstance(instructions, str):
            _add_segment(
                segments,
                path_map,
                ("instructions",),
                channel="instructions",
                text=instructions,
                mutable=True,
            )
        else:
            raise UnsupportedContentError("Non-string 'instructions' is not supported")

    inp = payload.get("input")
    if inp is None:
        return
    if isinstance(inp, str):
        _add_segment(segments, path_map, ("input",), channel="prompt.input", text=inp, mutable=True)
        return
    if not isinstance(inp, list):
        raise MalformedProtocolError("'input' must be a string or list")

    for idx, item in enumerate(inp):
        if isinstance(item, str):
            _add_segment(
                segments, path_map, ("input", idx), channel="prompt.input", text=item, mutable=True
            )
            continue
        if not isinstance(item, dict):
            raise MalformedProtocolError(f"input[{idx}] must be an object or string")

        for meta_key in ("id", "call_id", "name"):
            meta_val = item.get(meta_key)
            if isinstance(meta_val, str) and meta_val:
                _add_segment(
                    segments,
                    path_map,
                    ("input", idx, meta_key),
                    channel="protocol.meta",
                    text=meta_val,
                    mutable=False,
                )

        item_type = item.get("type")
        if item_type in (None, "message"):
            _extract_content_parts(
                item.get("content"),
                base_path=("input", idx, "content"),
                channel="prompt.input",
                segments=segments,
                path_map=path_map,
            )
        elif item_type == "function_call_output":
            output = item.get("output")
            if isinstance(output, str):
                _add_segment(
                    segments,
                    path_map,
                    ("input", idx, "output"),
                    channel="tool.output",
                    text=output,
                    mutable=True,
                )
            elif isinstance(output, list):
                _extract_content_parts(
                    output,
                    base_path=("input", idx, "output"),
                    channel="tool.output",
                    segments=segments,
                    path_map=path_map,
                )
            elif output is not None:
                raise UnsupportedContentError(
                    f"Unsupported function_call_output type at input[{idx}]"
                )
        elif item_type == "additional_tools":
            # New Codex tool catalogs: inspect every string, but never mutate
            # executable definitions or schemas. Sensitive catalogs fail closed.
            if not isinstance(item.get("tools"), list):
                raise MalformedProtocolError("additional_tools.tools must be a list")
            _extract_catalog_strings(item["tools"], ("input", idx, "tools"), segments, path_map)
        elif item_type == "custom_tool_call":
            value = item.get("input")
            if not isinstance(value, str):
                raise UnsupportedContentError("custom_tool_call.input must be text")
            _add_segment(segments, path_map, ("input", idx, "input"), channel="tool.args", text=value, mutable=True)
        elif item_type == "custom_tool_call_output":
            _extract_content_parts(item.get("output"), base_path=("input", idx, "output"), channel="tool.output", segments=segments, path_map=path_map)
        elif item_type == "function_call":
            args = item.get("arguments")
            if isinstance(args, str):
                _add_segment(
                    segments,
                    path_map,
                    ("input", idx, "arguments"),
                    channel="tool.args",
                    text=args,
                    mutable=True,
                )
            elif args is not None:
                raise UnsupportedContentError(f"Non-string function_call arguments at input[{idx}]")
        else:
            raise UnsupportedContentError(
                f"Unsupported Responses input item type '{item_type}' at input[{idx}]"
            )


def _extract_catalog_strings(value, path, segments, path_map) -> None:
    if isinstance(value, str):
        _add_segment(segments, path_map, path, channel="tool.definition", text=value, mutable=False)
    elif isinstance(value, list):
        for idx, child in enumerate(value):
            _extract_catalog_strings(child, (*path, idx), segments, path_map)
    elif isinstance(value, dict):
        for key, child in value.items():
            # Keys are transmitted too; scan them without permitting rewrites.
            key_path = (*path, key)
            _add_segment(segments, path_map, (*key_path, "__key__"), channel="tool.definition", text=key, mutable=False)
            _extract_catalog_strings(child, key_path, segments, path_map)


def _extract_chat_completions_fields(
    payload: dict[str, Any],
    segments: list[FieldSegment],
    path_map: dict[str, tuple[PathStep, ...]],
) -> None:
    messages = payload.get("messages")
    if not isinstance(messages, list):
        raise MalformedProtocolError("'messages' must be a list")

    for idx, msg in enumerate(messages):
        if not isinstance(msg, dict):
            raise MalformedProtocolError(f"messages[{idx}] must be an object")
        role = msg.get("role", "")
        channel = "tool.output" if role == "tool" else "prompt.input"
        if isinstance(msg.get("tool_call_id"), str):
            _add_segment(
                segments,
                path_map,
                ("messages", idx, "tool_call_id"),
                channel="protocol.meta",
                text=msg["tool_call_id"],
                mutable=False,
            )
        _extract_content_parts(
            msg.get("content"),
            base_path=("messages", idx, "content"),
            channel=channel,
            segments=segments,
            path_map=path_map,
        )
        tool_calls = msg.get("tool_calls")
        if isinstance(tool_calls, list):
            for t_idx, tc in enumerate(tool_calls):
                if not isinstance(tc, dict):
                    continue
                if isinstance(tc.get("id"), str):
                    _add_segment(
                        segments,
                        path_map,
                        ("messages", idx, "tool_calls", t_idx, "id"),
                        channel="protocol.meta",
                        text=tc["id"],
                        mutable=False,
                    )
                fn = tc.get("function")
                if isinstance(fn, dict) and isinstance(fn.get("arguments"), str):
                    _add_segment(
                        segments,
                        path_map,
                        ("messages", idx, "tool_calls", t_idx, "function", "arguments"),
                        channel="tool.args",
                        text=fn["arguments"],
                        mutable=True,
                    )


def _extract_content_parts(
    content: Any,
    *,
    base_path: tuple[PathStep, ...],
    channel: str,
    segments: list[FieldSegment],
    path_map: dict[str, tuple[PathStep, ...]],
) -> None:
    if content is None:
        return
    if isinstance(content, str):
        _add_segment(segments, path_map, base_path, channel=channel, text=content, mutable=True)
        return
    if not isinstance(content, list):
        raise UnsupportedContentError(
            f"Unsupported content container at {format_field_path(base_path)}"
        )

    for p_idx, part in enumerate(content):
        if not isinstance(part, dict):
            raise UnsupportedContentError(
                f"Unsupported content element at {format_field_path((*base_path, p_idx))}"
            )
        part_type = part.get("type")
        if part_type in ("input_text", "output_text", "text") and isinstance(part.get("text"), str):
            _add_segment(
                segments,
                path_map,
                (*base_path, p_idx, "text"),
                channel=channel,
                text=part["text"],
                mutable=True,
            )
        else:
            raise UnsupportedContentError(
                f"Unsupported content part '{part_type}' at {format_field_path((*base_path, p_idx))}"
            )
