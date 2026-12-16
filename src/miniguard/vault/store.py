"""Windows DPAPI protected storage for upstream credentials and local dictionaries."""

from __future__ import annotations

import ctypes
from ctypes import wintypes
import json
import os
from pathlib import Path
import sys
import tempfile


class SecretStoreError(RuntimeError):
    """Raised when reading or writing DPAPI-protected local secrets fails."""


if sys.platform == "win32":

    class _DATA_BLOB(ctypes.Structure):
        _fields_ = [
            ("cbData", wintypes.DWORD),
            ("pbData", ctypes.POINTER(ctypes.c_ubyte)),
        ]

    _crypt32 = ctypes.WinDLL("crypt32", use_last_error=True)
    _kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

    _crypt32.CryptProtectData.argtypes = [
        ctypes.POINTER(_DATA_BLOB),
        wintypes.LPCWSTR,
        ctypes.POINTER(_DATA_BLOB),
        ctypes.c_void_p,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.POINTER(_DATA_BLOB),
    ]
    _crypt32.CryptProtectData.restype = wintypes.BOOL

    _crypt32.CryptUnprotectData.argtypes = [
        ctypes.POINTER(_DATA_BLOB),
        ctypes.POINTER(wintypes.LPWSTR),
        ctypes.POINTER(_DATA_BLOB),
        ctypes.c_void_p,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.POINTER(_DATA_BLOB),
    ]
    _crypt32.CryptUnprotectData.restype = wintypes.BOOL

    _kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    _kernel32.LocalFree.restype = ctypes.c_void_p

    def dpapi_protect(plaintext: bytes, *, description: str = "MiniGuard") -> bytes:
        """Encrypt bytes bound to the current Windows user via CryptProtectData."""
        if not plaintext:
            return b""
        buf = ctypes.create_string_buffer(plaintext, len(plaintext))
        in_blob = _DATA_BLOB(len(plaintext), ctypes.cast(buf, ctypes.POINTER(ctypes.c_ubyte)))
        out_blob = _DATA_BLOB()
        ok = _crypt32.CryptProtectData(
            ctypes.byref(in_blob),
            description,
            None,
            None,
            None,
            0x01,  # CRYPTPROTECT_UI_FORBIDDEN
            ctypes.byref(out_blob),
        )
        if not ok:
            raise SecretStoreError(f"CryptProtectData failed: winerror={ctypes.get_last_error()}")
        try:
            return ctypes.string_at(out_blob.pbData, out_blob.cbData)
        finally:
            _kernel32.LocalFree(out_blob.pbData)

    def dpapi_unprotect(ciphertext: bytes) -> bytes:
        """Decrypt bytes protected for the current Windows user via CryptUnprotectData."""
        if not ciphertext:
            return b""
        buf = ctypes.create_string_buffer(ciphertext, len(ciphertext))
        in_blob = _DATA_BLOB(len(ciphertext), ctypes.cast(buf, ctypes.POINTER(ctypes.c_ubyte)))
        out_blob = _DATA_BLOB()
        ok = _crypt32.CryptUnprotectData(
            ctypes.byref(in_blob),
            None,
            None,
            None,
            None,
            0x01,  # CRYPTPROTECT_UI_FORBIDDEN
            ctypes.byref(out_blob),
        )
        if not ok:
            raise SecretStoreError(f"CryptUnprotectData failed: winerror={ctypes.get_last_error()}")
        try:
            return ctypes.string_at(out_blob.pbData, out_blob.cbData)
        finally:
            _kernel32.LocalFree(out_blob.pbData)

else:

    def dpapi_protect(plaintext: bytes, *, description: str = "MiniGuard") -> bytes:
        raise SecretStoreError("Windows DPAPI is only available on Windows hosts")

    def dpapi_unprotect(ciphertext: bytes) -> bytes:
        raise SecretStoreError("Windows DPAPI is only available on Windows hosts")


class ProtectedCredentialStore:
    """Stores upstream API keys per destination host encrypted with Windows DPAPI."""

    def __init__(self, base_dir: Path | None = None) -> None:
        if base_dir is None:
            local_app_data = os.environ.get("LOCALAPPDATA") or str(Path.home())
            base_dir = Path(local_app_data) / "MiniGuard" / "secrets"
        self.base_dir = base_dir
        self._memory_fallback: dict[str, str] = {}

    def _file_path(self) -> Path:
        return self.base_dir / "upstream_credentials.dpapi"

    def _load_all(self) -> dict[str, str]:
        path = self._file_path()
        if not path.exists():
            return dict(self._memory_fallback)
        decrypted = dpapi_unprotect(path.read_bytes())
        data = json.loads(decrypted.decode("utf-8"))
        if not isinstance(data, dict):
            raise SecretStoreError("Corrupted credential store structure")
        return {str(k): str(v) for k, v in data.items()}

    def _save_all(self, mapping: dict[str, str]) -> None:
        self.base_dir.mkdir(parents=True, exist_ok=True)
        raw = json.dumps(mapping, ensure_ascii=False).encode("utf-8")
        encrypted = dpapi_protect(raw, description="MiniGuard Upstream Credentials")
        target = self._file_path()
        fd, tmp_name = tempfile.mkstemp(dir=str(self.base_dir), prefix=".cred_", suffix=".tmp")
        tmp_path = Path(tmp_name)
        try:
            with os.fdopen(fd, "wb") as handle:
                handle.write(encrypted)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(tmp_path, target)
        except Exception:
            if tmp_path.exists():
                tmp_path.unlink(missing_ok=True)
            raise

    def set_upstream_key(self, destination_host: str, api_key: str, *, persist: bool = True) -> None:
        host = destination_host.strip().lower()
        if not host or not api_key:
            raise ValueError("destination_host and api_key must be non-empty")
        if not persist:
            self._memory_fallback[host] = api_key
            return
        mapping = self._load_all()
        mapping[host] = api_key
        self._save_all(mapping)

    def get_upstream_key(self, destination_host: str) -> str | None:
        host = destination_host.strip().lower()
        if host in self._memory_fallback:
            return self._memory_fallback[host]
        return self._load_all().get(host)
