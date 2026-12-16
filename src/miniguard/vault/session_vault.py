"""Session-isolated in-memory Vault and ephemeral gateway session registry."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
import secrets
import threading
import uuid

CATEGORY_LABELS: dict[str, str] = {
    "account": "账号",
    "phone": "手机号",
    "email": "邮箱",
    "customer_name": "客户",
}


class SessionVault:
    """In-memory session-scoped placeholder vault with collision avoidance."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        # (session_id, category, canonical_key) -> placeholder
        self._forward: dict[tuple[str, str, str], str] = {}
        # (session_id, category) -> next integer index
        self._counters: dict[tuple[str, str], int] = {}
        # session_id -> set of allocated placeholders
        self._used_placeholders: dict[str, set[str]] = {}

    def get_or_allocate(
        self,
        session_id: str,
        category: str,
        canonical_key: str,
        *,
        reserved_literals: set[str] | None = None,
    ) -> str:
        """Return an existing placeholder for (session, category, key) or allocate a new one."""
        reserved = reserved_literals or set()
        key = (session_id, category, canonical_key)
        with self._lock:
            existing = self._forward.get(key)
            if existing is not None:
                return existing

            label = CATEGORY_LABELS.get(category, category)
            counter_key = (session_id, category)
            idx = self._counters.get(counter_key, 1)
            used = self._used_placeholders.setdefault(session_id, set())

            while True:
                candidate = f"〔{label}{idx}〕"
                idx += 1
                if candidate not in used and candidate not in reserved:
                    break

            self._counters[counter_key] = idx
            self._forward[key] = candidate
            used.add(candidate)
            return candidate

    def clear_session(self, session_id: str) -> None:
        """Erase all mappings associated with a single session."""
        with self._lock:
            keys_to_del = [k for k in self._forward if k[0] == session_id]
            for k in keys_to_del:
                del self._forward[k]
            counter_keys = [k for k in self._counters if k[0] == session_id]
            for k in counter_keys:
                del self._counters[k]
            self._used_placeholders.pop(session_id, None)

    def clear_all(self) -> None:
        """Erase all in-memory mappings."""
        with self._lock:
            self._forward.clear()
            self._counters.clear()
            self._used_placeholders.clear()

    def mapping_count(self, session_id: str) -> int:
        """Return number of distinct entities mapped in this session."""
        with self._lock:
            return sum(1 for k in self._forward if k[0] == session_id)


@dataclass(frozen=True)
class SessionRecord:
    """Active protected gateway session bound to a single client launcher or entry."""

    session_id: str
    ephemeral_token: str
    destination: str
    entry_type: str
    created_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))


class SessionRegistry:
    """Manages active sessions and their ephemeral local bearer tokens."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._by_token: dict[str, SessionRecord] = {}
        self._by_id: dict[str, SessionRecord] = {}

    def create_session(self, *, destination: str, entry_type: str) -> SessionRecord:
        session_id = f"sess_{uuid.uuid4().hex[:12]}"
        token = f"sk-mg-session-{secrets.token_urlsafe(24)}"
        record = SessionRecord(
            session_id=session_id,
            ephemeral_token=token,
            destination=destination,
            entry_type=entry_type,
        )
        with self._lock:
            self._by_token[token] = record
            self._by_id[session_id] = record
        return record

    def authenticate(self, bearer_token: str) -> SessionRecord | None:
        token = bearer_token.strip()
        if token.lower().startswith("bearer "):
            token = token[7:].strip()
        with self._lock:
            return self._by_token.get(token)

    def close_session(self, session_id: str, vault: SessionVault) -> None:
        with self._lock:
            record = self._by_id.pop(session_id, None)
            if record is not None:
                self._by_token.pop(record.ephemeral_token, None)
        vault.clear_session(session_id)
