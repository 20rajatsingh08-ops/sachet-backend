"""Base ABC, URL extraction helper, and PII-safe logging for external connectors."""

from __future__ import annotations

import re
from abc import ABC, abstractmethod
from typing import Any

from app.core.logging import get_logger, scrub_text, scrub_value
from app.integrations.connectors.schemas import (
    ConnectorResult,
    IntegrationPlatform,
    NormalizedIntakeItem,
)

logger = get_logger("cyberguard.connectors")

_URL_RE = re.compile(r"https?://[^\s<>'\"`\]\)]+", re.IGNORECASE)


def extract_urls(text: str) -> list[str]:
    """Extract deduplicated HTTP/HTTPS URLs from raw intake text, stripping trailing punctuation."""
    if not text:
        return []
    seen: set[str] = set()
    urls: list[str] = []
    for raw in _URL_RE.findall(text):
        cleaned = raw.rstrip(".,;:!?")
        if cleaned and cleaned not in seen:
            seen.add(cleaned)
            urls.append(cleaned)
    return urls


_SENSITIVE_CONNECTOR_KEYS = ("token", "secret", "password", "api_key", "key", "auth", "cookie")


def log_connector_event(
    event: str,
    *,
    platform: IntegrationPlatform,
    extra: dict[str, Any] | None = None,
) -> None:
    """Emit structured logs with mandatory PII, token, and bot-secret scrubbing."""
    raw = dict(extra or {})
    pre_scrubbed = {
        k: "[REDACTED]"
        if any(bad in k.lower() for bad in _SENSITIVE_CONNECTOR_KEYS)
        else v
        for k, v in raw.items()
    }
    safe_extra = scrub_value(pre_scrubbed)
    if isinstance(safe_extra, dict):
        safe_extra["platform"] = platform.value
    else:
        safe_extra = {"platform": platform.value}
    logger.info(scrub_text(event), extra={"extra_fields": safe_extra})


class BaseIntegrationConnector(ABC):
    """Abstract base class implemented by every SACHET platform connector."""

    platform: IntegrationPlatform

    @abstractmethod
    def validate_consent(self, payload: dict[str, Any]) -> bool:
        """Verify explicit user opt-in / webhook consent before processing."""

    @abstractmethod
    def normalize_payload(self, raw_payload: dict[str, Any]) -> NormalizedIntakeItem:
        """Convert platform-specific webhook/API payload into NormalizedIntakeItem."""

    @abstractmethod
    async def route_workflow(self, item: NormalizedIntakeItem) -> ConnectorResult:
        """Dispatch normalized item through SACHET workflows."""

    @abstractmethod
    def format_reply(self, result: ConnectorResult) -> str:
        """Format ConnectorResult into a concise, platform-safe reply message."""
