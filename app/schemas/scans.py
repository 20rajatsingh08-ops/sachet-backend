"""Scan request/response schemas matching validateScanResponse."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field

from app.schemas.agents import ConfidenceBand, RiskLevel, TrustStatus


class UrlScanRequest(BaseModel):
    url: str = Field(min_length=4, max_length=2048)
    metadata: dict[str, str | int | bool] = Field(default_factory=dict)


class MessageScanRequest(BaseModel):
    content: str = Field(min_length=1, max_length=10_000)
    channel: Literal["sms", "whatsapp", "slack", "generic"] = "sms"
    sender: str | None = None


class EmailScanRequest(BaseModel):
    sender: str = Field(default="", max_length=320)
    replyTo: str | None = Field(default=None, max_length=320)
    subject: str = Field(default="", max_length=512)
    body: str = Field(min_length=1, max_length=25_000)
    attachments: list[str] = Field(default_factory=list)


class ScanResultResponse(BaseModel):
    taskId: str
    reportId: str | None = None
    scanner: Literal["website", "message", "email", "media"]
    transport: Literal["polling", "sse", "websocket"] = "polling"
    jobState: Literal["idle", "queued", "running", "complete", "failed", "canceled", "unknown"] = "complete"
    riskLevel: RiskLevel
    confidencePercent: float | None = Field(default=None, ge=0, le=100)
    confidenceBand: ConfidenceBand = "unverified"
    trustStatus: TrustStatus = "unverified"
    headline: str
    summary: str
    unknowns: list[str] = Field(default_factory=list)
    limitations: list[str] = Field(default_factory=list)
    recommendations: list[str] = Field(default_factory=list)
    evidence_citations: list[str] = Field(default_factory=list)
    maskedCount: int = 0
    createdAt: str


class MediaJobAcceptedResponse(BaseModel):
    taskId: str
    statusUrl: str
    streamUrl: str
