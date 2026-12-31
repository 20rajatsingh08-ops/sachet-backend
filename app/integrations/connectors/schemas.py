"""Pydantic v2 schemas for the shared Integration Adapter Layer."""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Any, Literal

from pydantic import BaseModel, Field


class IntegrationPlatform(str, Enum):
    TELEGRAM = "telegram"
    YOUTUBE = "youtube"
    GMAIL = "gmail"
    OUTLOOK = "outlook"
    WHATSAPP = "whatsapp"
    SMS = "sms"
    INSTAGRAM = "instagram"
    FACEBOOK = "facebook"


class NormalizedIntakeItem(BaseModel):
    """Normalized intake payload from any external messaging, email, or video platform."""

    platform: IntegrationPlatform
    external_message_id: str = Field(min_length=1, max_length=256)
    user_id: str | None = Field(default=None, max_length=128)
    sender_handle: str = Field(default="", max_length=256)
    sender_display_name: str = Field(default="", max_length=256)
    text_content: str = Field(default="", max_length=50_000)
    extracted_urls: list[str] = Field(default_factory=list)
    media_refs: list[str] = Field(default_factory=list)
    metadata: dict[str, Any] = Field(default_factory=dict)
    received_at: str = Field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )
    consent_verified: bool = False


class ConnectorResult(BaseModel):
    """Normalized SACHET response returned to an external connector."""

    platform: IntegrationPlatform
    workflow_used: Literal["comms_scan", "website_scan", "media_scan"]
    scan_id: str = Field(min_length=1, max_length=128)
    risk_level: Literal["critical", "high", "medium", "low", "unknown"]
    confidence_percent: float | None = Field(default=None, ge=0.0, le=100.0)
    confidence_band: Literal["high", "moderate", "low", "unverified"] = "unverified"
    summary: str = Field(min_length=1, max_length=2000)
    unknowns: list[str] = Field(default_factory=list)
    limitations: list[str] = Field(default_factory=list)
    reply_text: str = Field(min_length=1, max_length=4000)
