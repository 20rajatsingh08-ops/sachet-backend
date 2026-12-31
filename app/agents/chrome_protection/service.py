"""Service layer for Agent 12: extension settings persistence & rate-limited URL checks."""

from __future__ import annotations

from collections.abc import Mapping
from datetime import datetime, timezone
from typing import Any, Protocol

from app.agents.chrome_protection.schemas import (
    ExtensionSettingsPatch,
    ExtensionSettingsPayload,
    ExtensionUrlCheckRequest,
    ExtensionUrlCheckResponse,
)
from app.agents.chrome_protection.tools import (
    fast_check_url,
    sanitize_extension_payload,
)
from app.agents.threat_intelligence.service import ThreatIntelligenceService
from app.core.logging import get_logger
from app.core.rate_limit import RateLimiter
from app.integrations.redis_client import CacheClientProtocol, InMemoryCacheClient

logger = get_logger("cyberguard.chrome_protection.service")


class ExtensionRateLimitError(RuntimeError):
    """Raised when extension URL check rate limit is exceeded."""


class ExtensionSettingsRepositoryProtocol(Protocol):
    """Persistence hook mirroring integrations & integration_permissions tables."""

    def get_settings(self, user_id: str) -> ExtensionSettingsPayload: ...

    def save_settings(self, user_id: str, settings: ExtensionSettingsPayload) -> ExtensionSettingsPayload: ...


class InMemoryExtensionRepository:
    """User-scoped in-memory mirror of integrations & integration_permissions."""

    def __init__(self) -> None:
        self._integrations: dict[str, dict[str, Any]] = {}
        self._permissions: dict[str, list[dict[str, Any]]] = {}

    def get_settings(self, user_id: str) -> ExtensionSettingsPayload:
        row = self._integrations.get(user_id)
        if row is None:
            default_cfg = ExtensionSettingsPayload()
            self.save_settings(user_id, default_cfg)
            return default_cfg
        return ExtensionSettingsPayload(**row["settings"])

    def save_settings(
        self,
        user_id: str,
        settings: ExtensionSettingsPayload,
    ) -> ExtensionSettingsPayload:
        now_iso = datetime.now(timezone.utc).isoformat()
        self._integrations[user_id] = {
            "user_id": user_id,
            "provider_key": "chrome_extension_mv3",
            "status": "connected",
            "consent_enabled": settings.auto_url_check or settings.lookalike_warnings,
            "settings": settings.model_dump(),
            "updated_at": now_iso,
        }
        self._permissions[user_id] = [
            {
                "user_id": user_id,
                "scope": scope,
                "granted": True,
                "granted_at": now_iso,
            }
            for scope in settings.granted_scopes
        ]
        return settings

    def get_permissions(self, user_id: str, *, requester_id: str) -> list[dict[str, Any]]:
        if requester_id != user_id:
            raise PermissionError("Cross-user access to integration_permissions denied.")
        return list(self._permissions.get(user_id, []))


class ChromeProtectionService:
    """Manages extension settings and rate-limited low-latency URL checks."""

    def __init__(
        self,
        *,
        cache: CacheClientProtocol | None = None,
        repo: ExtensionSettingsRepositoryProtocol | None = None,
        threat_intel: ThreatIntelligenceService | None = None,
        rate_limit_per_min: int = 120,
    ) -> None:
        self._cache: CacheClientProtocol = cache or InMemoryCacheClient()
        self._repo: ExtensionSettingsRepositoryProtocol = repo or InMemoryExtensionRepository()
        self._threat_intel = threat_intel
        self._limiter = RateLimiter(self._cache)
        self._rate_limit = rate_limit_per_min

    def get_settings(self, user_id: str) -> ExtensionSettingsPayload:
        return self._repo.get_settings(user_id)

    def patch_settings(
        self,
        user_id: str,
        patch: ExtensionSettingsPatch,
    ) -> ExtensionSettingsPayload:
        current = self._repo.get_settings(user_id)
        updated = current.model_copy(
            update={
                "lookalike_warnings": (
                    patch.lookalike_warnings
                    if patch.lookalike_warnings is not None
                    else current.lookalike_warnings
                ),
                "auto_url_check": (
                    patch.auto_url_check
                    if patch.auto_url_check is not None
                    else current.auto_url_check
                ),
                "sync_history": (
                    patch.sync_history
                    if patch.sync_history is not None
                    else current.sync_history
                ),
                "minimum_permissions": True,
            }
        )
        return self._repo.save_settings(user_id, updated)

    def check_url(
        self,
        user_id: str,
        payload: ExtensionUrlCheckRequest | Mapping[str, Any],
        *,
        strict_privacy_reject: bool = True,
    ) -> ExtensionUrlCheckResponse:
        rl = self._limiter.check(
            scope="chrome_check_url",
            principal=user_id,
            limit=self._rate_limit,
            window_seconds=60,
        )
        if not rl.allowed:
            raise ExtensionRateLimitError(
                f"Extension URL check rate limit exceeded; retry in {rl.retry_after}s."
            )

        if isinstance(payload, Mapping):
            cleaned, _stripped = sanitize_extension_payload(payload, strict_reject=strict_privacy_reject)
            req = ExtensionUrlCheckRequest(**cleaned)
        else:
            req = payload

        res = fast_check_url(
            req.url,
            cache=self._cache,
            threat_intel=self._threat_intel,
            check_intel=True,
        )
        logger.info(
            "chrome_protection.check_url",
            extra={
                "extra_fields": {
                    "risk_level": res.risk_level,
                    "warning_type": res.warning_type,
                    "cached": res.cached,
                }
            },
        )
        return res
