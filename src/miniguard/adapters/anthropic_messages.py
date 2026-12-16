"""Anthropic Messages API adapter for Claude Code (/v1/messages)."""

from __future__ import annotations

from typing import Any

from miniguard.adapters.base import (
    MalformedProtocolError,
    ParsedProtocolRequest,
    PathStep,
    UnsupportedContentError,
    format_field_path,
)
from miniguard.domain.models import FieldSegment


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


class AnthropicMessagesAdapter:
    """Adapter for Claude Code Anthropic Messages API requests."""

    @staticmethod
    def parse(payload: dict[str, Any]) -> ParsedProtocolRequest:
        if not isinstance(payload, dict):
            raise MalformedProtocolError("Request body must be a JSON object")

        segments: list[FieldSegment] = []
        path_map: dict[str, tuple[PathStep, ...]] = {}

        if isinstance(payload.get("model"), str) and payload["model"]:
            _add_segment(
                segments,
                path_map,
                ("model",),
                channel="protocol.meta",
                text=payload["model"],
                mutable=False,
            )

        metadata = payload.get("metadata")
        if isinstance(metadata, dict) and isinstance(metadata.get("user_id"), str):
            _add_segment(
                segments,
                path_map,
                ("metadata", "user_id"),
                channel="protocol.meta",
                text=metadata["user_id"],
                mutable=False,
            )

        system = payload.get("system")
        if isinstance(system, str):
            _add_segment(
                segments, path_map, ("system",), channel="instructions", text=system, mutable=True
            )
        elif isinstance(system, list):
            for idx, block in enumerate(system):
                if (
                    isinstance(block, dict)
                    and block.get("type") == "text"
                    and isinstance(block.get("text"), str)
                ):
                    _add_segment(
                        segments,
                        path_map,
                        ("system", idx, "text"),
                        channel="instructions",
                        text=block["text"],
                        mutable=True,
                    )
                else:
                    raise UnsupportedContentError(f"Unsupported system block at system[{idx}]")
        elif system is not None:
            raise UnsupportedContentError("Unsupported 'system' type")

        messages = payload.get("messages")
        if not isinstance(messages, list):
            raise MalformedProtocolError("'messages' must be a list")

        for idx, msg in enumerate(messages):
            if not isinstance(msg, dict):
                raise MalformedProtocolError(f"messages[{idx}] must be an object")
            _extract_message_content(
                msg.get("content"),
                base_path=("messages", idx, "content"),
                segments=segments,
                path_map=path_map,
                role=msg.get("role"),
            )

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

        return ParsedProtocolRequest(
            endpoint_kind="anthropic_messages",
            raw_payload=payload,
            segments=tuple(segments),
            path_map=path_map,
        )


def _extract_message_content(
    content: Any,
    *,
    base_path: tuple[PathStep, ...],
    segments: list[FieldSegment],
    path_map: dict[str, tuple[PathStep, ...]],
    role: str | None = None,
) -> None:
    if isinstance(content, str):
        _add_segment(
            segments, path_map, base_path, channel="prompt.input", text=content, mutable=True
        )
        return
    if not isinstance(content, list):
        raise UnsupportedContentError(
            f"Unsupported message content at {format_field_path(base_path)}"
        )

    for b_idx, block in enumerate(content):
        if not isinstance(block, dict):
            raise UnsupportedContentError(
                f"Unsupported block at {format_field_path((*base_path, b_idx))}"
            )
        btype = block.get("type")
        if btype == "text" and isinstance(block.get("text"), str):
            _add_segment(
                segments,
                path_map,
                (*base_path, b_idx, "text"),
                channel="prompt.input",
                text=block["text"],
                mutable=True,
            )
        elif btype == "thinking":
            # Signed assistant reasoning must be replayed unchanged. Inspect its
            # readable text as immutable: a hit blocks rather than breaking signatures.
            if (role != "assistant" or not isinstance(block.get("thinking"), str)
                    or not isinstance(block.get("signature"), str) or not block["signature"]):
                raise UnsupportedContentError(
                    f"Malformed assistant thinking block at {format_field_path((*base_path, b_idx))}"
                )
            _add_segment(
                segments, path_map, (*base_path, b_idx, "thinking"),
                channel="assistant.thinking", text=block["thinking"], mutable=False,
            )
        elif btype == "redacted_thinking":
            if role != "assistant" or not isinstance(block.get("data"), str) or not block["data"]:
                raise UnsupportedContentError(
                    f"Malformed assistant redacted_thinking block at {format_field_path((*base_path, b_idx))}"
                )
            # Provider-encrypted reasoning is an opaque protocol artifact, not text
            # to decode/redact. Preserve it; this does not claim plaintext inspection.
        elif btype == "tool_use":
            for meta_key in ("id", "name"):
                if isinstance(block.get(meta_key), str) and block[meta_key]:
                    _add_segment(
                        segments,
                        path_map,
                        (*base_path, b_idx, meta_key),
                        channel="protocol.meta",
                        text=block[meta_key],
                        mutable=False,
                    )
            if "input" in block:
                _extract_json_leaves(
                    block["input"],
                    path=(*base_path, b_idx, "input"),
                    channel="tool.args",
                    segments=segments,
                    path_map=path_map,
                )
        elif btype == "tool_result":
            if isinstance(block.get("tool_use_id"), str) and block["tool_use_id"]:
                _add_segment(
                    segments,
                    path_map,
                    (*base_path, b_idx, "tool_use_id"),
                    channel="protocol.meta",
                    text=block["tool_use_id"],
                    mutable=False,
                )
            inner = block.get("content")
            if isinstance(inner, str):
                _add_segment(
                    segments,
                    path_map,
                    (*base_path, b_idx, "content"),
                    channel="tool.output",
                    text=inner,
                    mutable=True,
                )
            elif isinstance(inner, list):
                for inner_idx, inner_block in enumerate(inner):
                    if (
                        isinstance(inner_block, dict)
                        and inner_block.get("type") == "text"
                        and isinstance(inner_block.get("text"), str)
                    ):
                        _add_segment(
                            segments,
                            path_map,
                            (*base_path, b_idx, "content", inner_idx, "text"),
                            channel="tool.output",
                            text=inner_block["text"],
                            mutable=True,
                        )
                    else:
                        raise UnsupportedContentError(
                            f"Unsupported tool_result block at {format_field_path((*base_path, b_idx, 'content', inner_idx))}"
                        )
            elif inner is not None:
                raise UnsupportedContentError(
                    f"Unsupported tool_result content at {format_field_path((*base_path, b_idx))}"
                )
        else:
            raise UnsupportedContentError(
                f"Unsupported Anthropic block type '{btype}' at {format_field_path((*base_path, b_idx))}"
            )


def _extract_json_leaves(
    value: Any,
    *,
    path: tuple[PathStep, ...],
    channel: str,
    segments: list[FieldSegment],
    path_map: dict[str, tuple[PathStep, ...]],
) -> None:
    if isinstance(value, str):
        _add_segment(segments, path_map, path, channel=channel, text=value, mutable=True)
    elif isinstance(value, list):
        for idx, item in enumerate(value):
            _extract_json_leaves(
                item, path=(*path, idx), channel=channel, segments=segments, path_map=path_map
            )
    elif isinstance(value, dict):
        for k, v in value.items():
            _extract_json_leaves(
                v, path=(*path, k), channel=channel, segments=segments, path_map=path_map
            )
