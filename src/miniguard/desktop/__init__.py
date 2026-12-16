"""Desktop clipboard and tray protection package."""

from miniguard.desktop.clipboard_guard import (
    ClipboardGuardResult,
    read_windows_clipboard,
    sanitize_clipboard_text,
    sanitize_windows_clipboard_in_place,
    write_windows_clipboard,
)

__all__ = [
    "ClipboardGuardResult",
    "read_windows_clipboard",
    "sanitize_clipboard_text",
    "sanitize_windows_clipboard_in_place",
    "write_windows_clipboard",
]
