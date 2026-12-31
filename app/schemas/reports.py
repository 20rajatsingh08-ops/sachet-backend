"""Report detail schemas matching validateReportDetailResponse."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field

from app.schemas.agents import ConfidenceBand, RiskLevel, TrustStatus


class ReportEvidenceSchema(BaseModel):
    id: str
    label: str
    detail: str
    severity: RiskLevel


class ReportAgentTraceSchema(BaseModel):
    id: str
    agent: str
    status: Literal["complete", "skipped", "unknown", "error"]
    durationMs: int = Field(ge=0)
    finding: str


class ReportSaferAlternativeSchema(BaseModel):
    name: str
    officialUrl: str
    reason: str
    tradeoffs: str
    limitations: str


class ReportDetailResponse(BaseModel):
    id: str
    title: str
    scanner: Literal["website", "message", "email", "media"]
    targetPreview: str
    riskLevel: RiskLevel
    confidencePercent: float | None = Field(default=None, ge=0, le=100)
    confidenceBand: ConfidenceBand = "unverified"
    trustStatus: TrustStatus = "unverified"
    createdAt: str
    executiveSummary: str
    evidence: list[ReportEvidenceSchema] = Field(default_factory=list)
    unknowns: list[str] = Field(default_factory=list)
    limitations: list[str] = Field(default_factory=list)
    recommendations: list[str] = Field(default_factory=list)
    saferAlternatives: list[ReportSaferAlternativeSchema] = Field(default_factory=list)
    agentTrace: list[ReportAgentTraceSchema] = Field(default_factory=list)
