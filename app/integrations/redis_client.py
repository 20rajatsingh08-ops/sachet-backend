"""Redis cache wrapper with TTL defaults, SHA-256 quota-safe keys, and in-memory fallback."""

from __future__ import annotations

import hashlib
import json
import time
from typing import TYPE_CHECKING, Any, Protocol

from app.core.logging import get_logger

if TYPE_CHECKING:
    from app.core.config import Settings

logger = get_logger("cyberguard.redis")

# Explicit TTL defaults (seconds) aligned with free/minimal-cost quota hygiene.
THREAT_INTEL_TTL_S = 1800  # 30 minutes
POLICY_TTL_S = 86_400  # 24 hours
DASHBOARD_TTL_S = 60  # 1 minute
JOB_STATE_TTL_S = 86_400  # 24 hours
RATE_LIMIT_DEFAULT_WINDOW_S = 60


def _digest(value: str) -> str:
    return hashlib.sha256(value.strip().lower().encode("utf-8")).hexdigest()[:32]


def threat_intel_key(provider: str, indicator: str) -> str:
    """Quota-safe cache key hashing the indicator so raw URLs/emails never appear in Redis."""
    return f"cg:intel:{provider.strip().lower()}:{_digest(indicator)}"


def ai_policy_key(platform_id: str, version: str = "latest") -> str:
    return f"cg:policy:{platform_id.strip().lower()}:{version.strip().lower()}"


def dashboard_key(user_id: str) -> str:
    return f"cg:dash:{_digest(user_id)}"


def job_progress_key(task_id: str) -> str:
    return f"cg:job:{task_id.strip()}"


def job_events_key(task_id: str) -> str:
    return f"cg:job_events:{task_id.strip()}"


def job_channel_name(task_id: str) -> str:
    return f"cg:chan:job:{task_id.strip()}"


def rate_limit_key(scope: str, principal: str) -> str:
    return f"cg:rl:{scope.strip().lower()}:{_digest(principal)}"


class CacheClientProtocol(Protocol):
    def get_json(self, key: str) -> Any | None: ...
    def set_json(self, key: str, value: Any, *, ttl_seconds: int) -> None: ...
    def delete(self, key: str) -> None: ...
    def incr_with_ttl(self, key: str, *, ttl_seconds: int) -> tuple[int, int]: ...
    def publish_event(self, channel: str, payload: dict[str, Any]) -> None: ...


class InMemoryCacheClient:
    """Thread-safe enough in-process TTL cache mirror for dev/test without Redis."""

    def __init__(self) -> None:
        self._store: dict[str, tuple[float, str]] = {}
        self._counters: dict[str, tuple[float, int]] = {}
        self._published: list[tuple[str, dict[str, Any]]] = []

    def get_json(self, key: str) -> Any | None:
        entry = self._store.get(key)
        if not entry:
            return None
        expires_at, raw = entry
        if time.monotonic() >= expires_at:
            self._store.pop(key, None)
            return None
        return json.loads(raw)

    def set_json(self, key: str, value: Any, *, ttl_seconds: int) -> None:
        if ttl_seconds <= 0:
            self._store.pop(key, None)
            return
        self._store[key] = (time.monotonic() + ttl_seconds, json.dumps(value, default=str))

    def delete(self, key: str) -> None:
        self._store.pop(key, None)
        self._counters.pop(key, None)

    def incr_with_ttl(self, key: str, *, ttl_seconds: int) -> tuple[int, int]:
        now = time.monotonic()
        entry = self._counters.get(key)
        if not entry or now >= entry[0]:
            expires_at = now + max(1, ttl_seconds)
            self._counters[key] = (expires_at, 1)
            return 1, max(1, ttl_seconds)
        expires_at, count = entry
        count += 1
        self._counters[key] = (expires_at, count)
        remaining = max(1, int(expires_at - now))
        return count, remaining

    def publish_event(self, channel: str, payload: dict[str, Any]) -> None:
        # Cap memory growth in long-running dev sessions.
        if len(self._published) >= 500:
            self._published.pop(0)
        self._published.append((channel, payload))


class RedisCacheClient:
    """Synchronous Redis client wrapper with safe JSON serialization and graceful errors."""

    def __init__(self, redis_url: str) -> None:
        import redis  # type: ignore[import-untyped]

        self._client = redis.from_url(redis_url, decode_responses=True, socket_timeout=2.0)

    def get_json(self, key: str) -> Any | None:
        try:
            raw = self._client.get(key)
            return json.loads(raw) if raw else None
        except Exception as exc:  # noqa: BLE001
            logger.warning("redis.get_failed", extra={"extra_fields": {"error": type(exc).__name__}})
            return None

    def set_json(self, key: str, value: Any, *, ttl_seconds: int) -> None:
        try:
            self._client.setex(key, max(1, ttl_seconds), json.dumps(value, default=str))
        except Exception as exc:  # noqa: BLE001
            logger.warning("redis.set_failed", extra={"extra_fields": {"error": type(exc).__name__}})

    def delete(self, key: str) -> None:
        try:
            self._client.delete(key)
        except Exception as exc:  # noqa: BLE001
            logger.warning("redis.delete_failed", extra={"extra_fields": {"error": type(exc).__name__}})

    def incr_with_ttl(self, key: str, *, ttl_seconds: int) -> tuple[int, int]:
        try:
            pipe = self._client.pipeline()
            pipe.incr(key)
            pipe.ttl(key)
            count, ttl = pipe.execute()
            count_int = int(count)
            ttl_int = int(ttl)
            if ttl_int < 0:
                self._client.expire(key, max(1, ttl_seconds))
                ttl_int = max(1, ttl_seconds)
            return count_int, max(1, ttl_int)
        except Exception as exc:  # noqa: BLE001
            logger.warning("redis.incr_failed", extra={"extra_fields": {"error": type(exc).__name__}})
            return 1, max(1, ttl_seconds)

    def publish_event(self, channel: str, payload: dict[str, Any]) -> None:
        try:
            self._client.publish(channel, json.dumps(payload, default=str))
        except Exception as exc:  # noqa: BLE001
            logger.warning("redis.publish_failed", extra={"extra_fields": {"error": type(exc).__name__}})


_default_cache: InMemoryCacheClient | None = None


def get_cache_client(settings: Settings | None = None) -> CacheClientProtocol:
    """Return Redis cache when reachable and installed, else in-memory TTL fallback."""
    global _default_cache
    from app.core.config import get_settings

    cfg = settings or get_settings()
    if cfg.app_env != "test" and cfg.redis_url:
        try:
            return RedisCacheClient(cfg.redis_url)
        except ImportError:
            logger.warning("redis.package_missing_fallback_memory")
    if _default_cache is None:
        _default_cache = InMemoryCacheClient()
    return _default_cache
