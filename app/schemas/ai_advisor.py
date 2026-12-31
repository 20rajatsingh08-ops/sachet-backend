"""AI Advisor analyze and compare schemas."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field


class AiAdvisorAnalyzeRequest(BaseModel):
    prompt: str = Field(min_length=1, max_length=25_000)
    targetPlatform: str = "enterprise-api-zdr"
    sensitivity: Literal["low", "moderate", "high"] = "moderate"


class AiAdvisorAnalyzeResponse(BaseModel):
    safeToSendAsIs: bool
    riskLevel: Literal["critical", "high", "medium", "low", "unknown"]
    maskedPreview: str
    maskedCount: int
    guidance: list[str] = Field(default_factory=list)
    disclaimer: str = "No AI platform is 100% safe for unredacted secrets."


class AiAdvisorCompareRequest(BaseModel):
    task: Literal["code", "docs", "support", "research"] = "code"
    sensitivity: Literal["low", "moderate", "high"] = "moderate"


class AiAdvisorPolicySummary(BaseModel):
    id: str
    name: str
    overallRating: Literal["pass", "warn", "block"]
    sourceDate: str


class AiAdvisorCompareResponse(BaseModel):
    platforms: list[AiAdvisorPolicySummary] = Field(default_factory=list)
    disclaimer: str = "No AI platform is 100% safe for unredacted secrets."
