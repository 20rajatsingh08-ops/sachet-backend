"""Bounded in-memory idempotency cache (drop-in interface for Redis)."""

from __future__ import annotations

import time
from typing import Any


class IdempotencyStore:
    """Stores recent request results keyed by (user_id, idempotency_key)."""

    def __init__(self, ttl_seconds: int = 86_400) -> None:
        self._ttl = ttl_seconds
        self._entries: dict[tuple[str, str], tuple[float, Any]] = {}

    def get(self, user_id: str, key: str | None) -> Any | None:
        if not key:
            return None
        compound = (user_id, key.strip())
        entry = self._entries.get(compound)
        if not entry:
            return None
        expires_at, value = entry
        if time.monotonic() > expires_at:
            self._entries.pop(compound, None)
            return None
        return value

    def set(self, user_id: str, key: str | None, value: Any) -> None:
        if not key:
            return
        self._entries[(user_id, key.strip())] = (time.monotonic() + self._ttl, value)


idempotency_store = IdempotencyStore()
