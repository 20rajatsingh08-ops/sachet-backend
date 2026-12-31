"""Quota-safe Redis-backed rate limiting helper and FastAPI dependency."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from fastapi import Depends, HTTPException, Request, status

from app.integrations.redis_client import (
    RATE_LIMIT_DEFAULT_WINDOW_S,
    CacheClientProtocol,
    get_cache_client,
    rate_limit_key,
)


@dataclass(frozen=True)
class RateLimitResult:
    allowed: bool
    limit: int
    remaining: int
    retry_after: int


class RateLimiter:
    """Fixed-window counter rate limiter backed by Redis or in-memory TTL cache."""

    def __init__(self, cache: CacheClientProtocol) -> None:
        self._cache = cache

    def check(
        self,
        *,
        scope: str,
        principal: str,
        limit: int,
        window_seconds: int = RATE_LIMIT_DEFAULT_WINDOW_S,
    ) -> RateLimitResult:
        key = rate_limit_key(scope, principal)
        count, retry_after = self._cache.incr_with_ttl(key, ttl_seconds=window_seconds)
        remaining = max(0, limit - count)
        return RateLimitResult(
            allowed=count <= limit,
            limit=limit,
            remaining=remaining,
            retry_after=retry_after,
        )


def rate_limit_dependency(
    scope: str,
    *,
    limit: int | None = None,
    window_seconds: int = RATE_LIMIT_DEFAULT_WINDOW_S,
):
    """Return a FastAPI dependency enforcing per-principal rate limits."""
    from app.core.config import get_settings

    async def _enforce(
        request: Request,
        settings: Any = Depends(get_settings),
    ) -> RateLimitResult:
        principal = (
            request.headers.get("Authorization", "")
            or (request.client.host if request.client else "unknown")
        )
        effective_limit = limit if limit is not None else settings.rate_limit_per_minute
        result = RateLimiter(get_cache_client(settings)).check(
            scope=scope,
            principal=principal,
            limit=effective_limit,
            window_seconds=window_seconds,
        )
        if not result.allowed:
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Rate limit exceeded. Please retry later.",
                headers={
                    "Retry-After": str(result.retry_after),
                    "X-RateLimit-Limit": str(result.limit),
                    "X-RateLimit-Remaining": "0",
                },
            )
        return result

    return _enforce
