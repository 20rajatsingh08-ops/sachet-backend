"""Extension bridge schemas matching validateExtensionConfigResponse."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field

from app.schemas.agents import RiskLevel, TrustStatus


class ExtensionSettingsFlags(BaseModel):
    blockLookalikes: bool = True
    warnDownloads: bool = True
    localPreScreening: bool = True


class ExtensionSettingsPatchRequest(BaseModel):
    installed: bool | None = None
    blockLookalikes: bool | None = None
    warnDownloads: bool | None = None
    localPreScreening: bool | None = None


class ExtensionConfigResponse(BaseModel):
    installed: bool
    manifestVersion: Literal["V3"] = "V3"
    version: str
    lastHeartbeat: str
    permissions: list[str] = Field(default_factory=list)
    blockedToday: int = 0
    settings: ExtensionSettingsFlags


class ExtensionCheckUrlRequest(BaseModel):
    url: str = Field(min_length=4, max_length=2048)
    source: Literal["navigation", "manual-test"] = "navigation"


class ExtensionCheckUrlResponse(BaseModel):
    normalizedUrl: str
    riskLevel: RiskLevel
    confidencePercent: float | None = Field(default=None, ge=0, le=100)
    trustStatus: TrustStatus
    verdict: str
    checkedAt: str
