"""Pydantic v2 schemas for Agent 12 (Chrome Protection)."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Literal

from pydantic import BaseModel, Field

from app.agents.orchestrator.schemas import RiskLevel

WarningType = Literal["none", "lookalike", "phishing_intel", "ssrf_blocked", "unknown"]

CHROME_PRIVACY_NOTICE = (
    "Chrome Protection uses minimum Manifest V3 permissions; zero passwords, cookies, "
    "or form values are ever collected."
)


class ExtensionUrlCheckRequest(BaseModel):
    url: str = Field(min_length=4, max_length=2048)
    tab_context_hash: str | None = Field(default=None, max_length=128)
    user_opt_in_history: bool = False


class ExtensionUrlCheckResponse(BaseModel):
    normalized_url: str
    risk_level: RiskLevel
    confidence: float | None = Field(default=None, ge=0.0, le=100.0)
    warning_type: WarningType = "unknown"
    reason: str
    lookalike_target: str | None = None
    unknowns: list[str] = Field(default_factory=list)
    cached: bool = False
    checked_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    limitations: list[str] = Field(default_factory=lambda: [CHROME_PRIVACY_NOTICE])


class ExtensionSettingsPayload(BaseModel):
    lookalike_warnings: bool = True
    auto_url_check: bool = True
    sync_history: bool = False
    minimum_permissions: Literal[True] = True
    granted_scopes: list[str] = Field(
        default_factory=lambda: ["activeTab", "storage", "declarativeNetRequest"]
    )


class ExtensionSettingsPatch(BaseModel):
    lookalike_warnings: bool | None = None
    auto_url_check: bool | None = None
    sync_history: bool | None = None
