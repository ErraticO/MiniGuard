"""Windows system tray icon and global hotkey (`Ctrl+Alt+M`) for desktop guard."""

from __future__ import annotations

import ctypes
from ctypes import wintypes
import sys
import threading
from typing import Callable

from miniguard.desktop.clipboard_guard import ClipboardGuardResult
from miniguard.i18n import get_locale, resolve_locale, set_locale, translate

_HOTKEY_SANITIZE_ID = 1
_MENU_SANITIZE_ID = 1001
_MENU_STATUS_ID = 1002
_MENU_CLEAR_VAULT_ID = 1003
_MENU_EXIT_ID = 1004


class WindowsTrayHost:
    """Lightweight pywin32 tray + global hotkey host for ChatGPT Desktop clipboard protection."""

    def __init__(
        self,
        *,
        on_sanitize_clipboard: Callable[[], ClipboardGuardResult],
        on_clear_vault: Callable[[], None],
        status_provider: Callable[[], str],
        locale: str | None = None,
    ) -> None:
        if sys.platform != "win32":
            raise RuntimeError(translate("desktop.windows_only", locale=locale))
        self.locale = resolve_locale(locale) if locale is not None else get_locale()
        self.on_sanitize_clipboard = on_sanitize_clipboard
        self.on_clear_vault = on_clear_vault
        self.status_provider = status_provider
        self._hwnd: int | None = None
        self._nid: tuple[object, ...] | None = None
        self._stop_event = threading.Event()

    def run_blocking(self) -> None:
        """Start the tray window message loop on the calling thread."""
        set_locale(self.locale)
        import win32api
        import win32con
        import win32gui

        wc = win32gui.WNDCLASS()
        hinst = wc.hInstance = win32api.GetModuleHandle(None)
        wc.lpszClassName = "MiniGuardTrayWindow"
        wc.lpfnWndProc = self._wnd_proc
        try:
            class_atom = win32gui.RegisterClass(wc)
        except win32gui.error:
            class_atom = wc.lpszClassName

        self._hwnd = win32gui.CreateWindow(
            class_atom,
            translate("desktop.title", locale=self.locale),
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            hinst,
            None,
        )

        hicon = win32gui.LoadIcon(0, win32con.IDI_SHIELD)
        notify_id = (
            self._hwnd,
            0,
            win32gui.NIF_ICON | win32gui.NIF_MESSAGE | win32gui.NIF_TIP,
            win32con.WM_USER + 20,
            hicon,
            translate("desktop.tooltip", locale=self.locale),
        )
        win32gui.Shell_NotifyIcon(win32gui.NIM_ADD, notify_id)
        self._nid = notify_id

        # Register global hotkey Ctrl+Alt+M (0x4D)
        ctypes.windll.user32.RegisterHotKey(
            self._hwnd,
            _HOTKEY_SANITIZE_ID,
            win32con.MOD_CONTROL | win32con.MOD_ALT,
            0x4D,
        )

        msg = wintypes.MSG()
        while not self._stop_event.is_set():
            ret = ctypes.windll.user32.GetMessageW(ctypes.byref(msg), 0, 0, 0)
            if ret <= 0:
                break
            ctypes.windll.user32.TranslateMessage(ctypes.byref(msg))
            ctypes.windll.user32.DispatchMessageW(ctypes.byref(msg))

    def stop(self) -> None:
        import win32con
        import win32gui

        self._stop_event.set()
        if self._hwnd is not None:
            ctypes.windll.user32.PostMessageW(self._hwnd, win32con.WM_CLOSE, 0, 0)
            try:
                win32gui.PostQuitMessage(0)
            except Exception:
                pass

    def _show_balloon(self, title: str, msg: str) -> None:
        import win32gui

        if self._hwnd is None or self._nid is None:
            return
        nid = (
            self._hwnd,
            0,
            win32gui.NIF_INFO,
            0,
            0,
            "MiniGuard",
            msg[:250],
            5000,
            title[:60],
            win32gui.NIIF_INFO,
        )
        try:
            win32gui.Shell_NotifyIcon(win32gui.NIM_MODIFY, nid)
        except Exception:
            pass

    def _wnd_proc(self, hwnd: int, msg: int, wparam: int, lparam: int) -> int:
        import win32con
        import win32gui

        if msg == win32con.WM_HOTKEY and wparam == _HOTKEY_SANITIZE_ID:
            res = self.on_sanitize_clipboard()
            self._show_balloon(translate("desktop.clipboard_title", locale=self.locale), res.message)
            return 0

        if msg == win32con.WM_USER + 20:
            if lparam == win32con.WM_RBUTTONUP:
                menu = win32gui.CreatePopupMenu()
                win32gui.AppendMenu(
                    menu, win32con.MF_STRING, _MENU_SANITIZE_ID, translate("desktop.sanitize", locale=self.locale)
                )
                win32gui.AppendMenu(menu, win32con.MF_STRING, _MENU_STATUS_ID, translate("desktop.status", locale=self.locale))
                win32gui.AppendMenu(menu, win32con.MF_STRING, _MENU_CLEAR_VAULT_ID, translate("desktop.clear", locale=self.locale))
                win32gui.AppendMenu(menu, win32con.MF_SEPARATOR, 0, "")
                win32gui.AppendMenu(menu, win32con.MF_STRING, _MENU_EXIT_ID, translate("desktop.exit", locale=self.locale))
                pos = win32gui.GetCursorPos()
                win32gui.SetForegroundWindow(hwnd)
                win32gui.TrackPopupMenu(
                    menu, win32con.TPM_LEFTALIGN, pos[0], pos[1], 0, hwnd, None
                )
                win32gui.PostMessage(hwnd, win32con.WM_NULL, 0, 0)
            elif lparam == win32con.WM_LBUTTONDBLCLK:
                res = self.on_sanitize_clipboard()
                self._show_balloon(translate("desktop.clipboard_title", locale=self.locale), res.message)
            return 0

        if msg == win32con.WM_COMMAND:
            cmd = wparam & 0xFFFF
            if cmd == _MENU_SANITIZE_ID:
                res = self.on_sanitize_clipboard()
                self._show_balloon(translate("desktop.clipboard_title", locale=self.locale), res.message)
            elif cmd == _MENU_STATUS_ID:
                self._show_balloon(translate("desktop.status_title", locale=self.locale), self.status_provider())
            elif cmd == _MENU_CLEAR_VAULT_ID:
                self.on_clear_vault()
                self._show_balloon("MiniGuard", translate("desktop.cleared", locale=self.locale))
            elif cmd == _MENU_EXIT_ID:
                self.stop()
            return 0

        if msg == win32con.WM_DESTROY:
            ctypes.windll.user32.UnregisterHotKey(hwnd, _HOTKEY_SANITIZE_ID)
            if self._nid is not None:
                try:
                    win32gui.Shell_NotifyIcon(win32gui.NIM_DELETE, (hwnd, 0))
                except Exception:
                    pass
            win32gui.PostQuitMessage(0)
            return 0

        return win32gui.DefWindowProc(hwnd, msg, wparam, lparam)
