"""Shared adapter base types, errors, and lossless JSON field-path reconstruction."""

from __future__ import annotations

import copy
from dataclasses import dataclass
from typing import Any

from miniguard.domain.models import FieldSegment


class UnsupportedContentError(ValueError):
    """Raised when a payload contains unsupported blocks (images, files, unknown types)."""


class MalformedProtocolError(ValueError):
    """Raised when an incoming API JSON payload violates expected structure."""


PathStep = str | int


def set_by_path(root: Any, path: tuple[PathStep, ...], new_value: str) -> None:
    """Mutate a nested JSON container at an exact parsed path tuple."""
    cursor = root
    for step in path[:-1]:
        cursor = cursor[step]
    cursor[path[-1]] = new_value


def format_field_path(path: tuple[PathStep, ...]) -> str:
    """Format a tuple of str/int path steps into a readable field_path string."""
    parts: list[str] = []
    for step in path:
        if isinstance(step, int):
            parts.append(f"[{step}]")
        elif not parts:
            parts.append(step)
        elif step.isidentifier():
            parts.append(f".{step}")
        else:
            parts.append(f"[{step!r}]")
    return "".join(parts)


@dataclass
class ParsedProtocolRequest:
    """Parsed API request retaining original JSON tree and field path bindings."""

    endpoint_kind: str
    raw_payload: dict[str, Any]
    segments: tuple[FieldSegment, ...]
    path_map: dict[str, tuple[PathStep, ...]]

    def rebuild(self, patched_texts: dict[str, str]) -> dict[str, Any]:
        """Reconstruct JSON payload applying patched texts while preserving protocol structure."""
        rebuilt = copy.deepcopy(self.raw_payload)
        for seg in self.segments:
            if not seg.mutable:
                continue
            new_text = patched_texts.get(seg.field_path, seg.text)
            if new_text != seg.text:
                set_by_path(rebuilt, self.path_map[seg.field_path], new_text)
        return rebuilt
