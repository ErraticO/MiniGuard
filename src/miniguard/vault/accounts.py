"""Local dictionaries with coordinated atomic persistence and live snapshots."""

from __future__ import annotations

from contextlib import contextmanager
from dataclasses import dataclass
import os
from pathlib import Path
import sys
import tempfile
import threading
from weakref import WeakValueDictionary

if sys.platform == "win32":
    import msvcrt
else:
    import fcntl

from miniguard.vault.store import SecretStoreError, dpapi_protect, dpapi_unprotect


# Windows byte-range locks also need serialization between handles in one process.
_path_locks: WeakValueDictionary = WeakValueDictionary()
_path_locks_guard = threading.Lock()


@dataclass(frozen=True)
class AccountImportResult:
    """Counts produced by importing a UTF-8 account list file."""

    added: int
    duplicates: int
    total: int


class AccountListStore:
    """Manages local exact-match account identifiers with atomic persistence."""

    def __init__(self, storage_path: Path | None = None, *, protected: bool = False) -> None:
        self.storage_path = storage_path.resolve() if storage_path is not None else None
        self.protected = protected
        if protected and storage_path is not None:
            legacy = storage_path.with_suffix(".txt")
            if legacy.exists():
                raise RuntimeError(
                    "Legacy plaintext dictionary exists. Rename the legacy .txt file to a backup "
                    "path, import that path with the CLI, verify the result, then remove the backup."
                )
        self._accounts: list[str] = []
        self._seen: set[str] = set()
        self._loaded = False
        with _path_locks_guard:
            key = os.path.normcase(str(self.storage_path)) if self.storage_path is not None else None
            self._thread_lock = (
                _path_locks.setdefault(key, threading.RLock())
                if key is not None else threading.RLock()
            )
        with self._transaction():
            self._refresh()

    @contextmanager
    def _transaction(self):
        """Serialize cooperating readers/writers using a stable sidecar, not the replaced file.

        Never delete the sidecar: doing so could give concurrent users different locks.
        Windows LK_LOCK retries for up to ten seconds, then raises on contention.
        """
        with self._thread_lock:
            if self.storage_path is None:
                yield
                return
            self.storage_path.parent.mkdir(parents=True, exist_ok=True)
            lock_path = self.storage_path.with_name(self.storage_path.name + ".lock")
            with lock_path.open("a+b") as handle:
                if sys.platform == "win32":
                    handle.seek(0)
                    msvcrt.locking(handle.fileno(), msvcrt.LK_LOCK, 1)
                else:
                    fcntl.flock(handle.fileno(), fcntl.LOCK_EX)
                before = self._accounts, self._seen, self._loaded
                try:
                    yield
                except BaseException:
                    self._accounts, self._seen, self._loaded = before
                    raise
                finally:
                    if sys.platform == "win32":
                        handle.seek(0)
                        msvcrt.locking(handle.fileno(), msvcrt.LK_UNLCK, 1)
                    else:
                        fcntl.flock(handle.fileno(), fcntl.LOCK_UN)

    def _refresh(self) -> None:
        if self.storage_path is None:
            return
        try:
            self._load_from_disk()
        except FileNotFoundError:
            # A new store may not exist yet; disappearance of an established one
            # is an error, not permission to silently overwrite it with stale data.
            if self._loaded:
                raise

    def _load_from_disk(self) -> None:
        assert self.storage_path is not None
        data = self.storage_path.read_bytes()
        if self.protected:
            if not data:
                raise SecretStoreError("Protected dictionary is empty or corrupted")
            data = dpapi_unprotect(data)
        raw = data.decode("utf-8")
        accounts: list[str] = []
        seen: set[str] = set()
        for line in raw.splitlines():
            item = line.strip()
            if item and item not in seen:
                seen.add(item)
                accounts.append(item)
        self._accounts = accounts
        self._seen = seen
        self._loaded = True

    def _save_atomic(self, accounts: list[str]) -> None:
        if self.storage_path is None:
            return
        self.storage_path.parent.mkdir(parents=True, exist_ok=True)
        content = "\n".join(accounts) + ("\n" if accounts else "")
        data = content.encode("utf-8")
        if self.protected:
            # Even an empty list must be a real DPAPI blob, never an empty file.
            data = dpapi_protect(data or b"\n", description="MiniGuard Local Dictionary")
        fd, tmp_name = tempfile.mkstemp(
            dir=str(self.storage_path.parent),
            prefix=".accounts_",
            suffix=".tmp",
        )
        tmp_path = Path(tmp_name)
        try:
            with os.fdopen(fd, "wb") as handle:
                handle.write(data)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(tmp_path, self.storage_path)
            self._loaded = True
        except Exception:
            if tmp_path.exists():
                tmp_path.unlink(missing_ok=True)
            raise

    def list_accounts(self) -> tuple[str, ...]:
        """Return an immutable snapshot of stored account identifiers."""
        with self._transaction():
            self._refresh()
            return tuple(self._accounts)

    def add(self, account: str) -> bool:
        """Add a single account identifier; returns False if blank or already present."""
        item = account.strip()
        with self._transaction():
            self._refresh()
            if not item or item in self._seen:
                return False
            updated = [*self._accounts, item]
            self._save_atomic(updated)
            self._accounts = updated
            self._seen = {*self._seen, item}
            return True

    def remove(self, account: str) -> bool:
        """Remove an account identifier; returns True if it existed."""
        item = account.strip()
        with self._transaction():
            self._refresh()
            if item not in self._seen:
                return False
            updated = [entry for entry in self._accounts if entry != item]
            self._save_atomic(updated)
            self._accounts = updated
            self._seen = self._seen - {item}
            return True

    def import_utf8_file(self, import_path: Path) -> AccountImportResult:
        """Append-merge one account per line from UTF-8 file; atomic on parse and save."""
        raw = import_path.read_bytes().decode("utf-8", errors="strict")
        with self._transaction():
            self._refresh()
            new_items: list[str] = []
            temp_seen = set(self._seen)
            duplicates = 0

            for line in raw.splitlines():
                item = line.strip()
                if not item:
                    continue
                if item in temp_seen:
                    duplicates += 1
                else:
                    temp_seen.add(item)
                    new_items.append(item)

            updated = [*self._accounts, *new_items]
            self._save_atomic(updated)
            self._accounts = updated
            self._seen = temp_seen
            return AccountImportResult(
                added=len(new_items),
                duplicates=duplicates,
                total=len(self._accounts),
            )


class CustomerDictStore(AccountListStore):
    """Manages local exact-match customer and project names reusing atomic list persistence."""

    def list_customers(self) -> tuple[str, ...]:
        """Return an immutable snapshot of stored customer/project names."""
        return self.list_accounts()
