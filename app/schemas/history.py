"""History list schemas matching validateHistoryResponse."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field

from app.schemas.agents import RiskLevel, TrustStatus


class HistoryItemSchema(BaseModel):
    id: str
    reportId: str
    scanner: Literal["website", "message", "email", "media"]
    targetPreview: str
    riskLevel: RiskLevel
    confidencePercent: float | None = Field(default=None, ge=0, le=100)
    trustStatus: TrustStatus = "unverified"
    createdAt: str
    maskedTokens: int = 0


class HistoryListResponse(BaseModel):
    items: list[HistoryItemSchema] = Field(default_factory=list)
    total: int
    retentionPolicy: str
