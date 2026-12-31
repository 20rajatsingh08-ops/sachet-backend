"""Shared Pydantic v2 schemas for all 12 agents and orchestrator outputs."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field

RiskLevel = Literal["critical", "high", "medium", "low", "unknown"]
ConfidenceBand = Literal["high", "moderate", "low", "unverified"]
TrustStatus = Literal["unknown", "unverified", "evidence-only", "verified"]
AgentStatus = Literal["pending", "running", "complete", "skipped", "error", "unknown"]
Modality = Literal["url", "email", "sms", "image", "audio", "video", "document", "prompt"]


class EvidenceItem(BaseModel):
    id: str
    label: str
    detail: str
    severity: RiskLevel
    source: str
    reliability: Literal["A", "B", "C"] = "B"
    observed_at: str


class AgentInput(BaseModel):
    task_id: str
    workspace_id: str
    modality: Modality
    sanitized_payload: str
    metadata: dict[str, str | int | bool] = Field(default_factory=dict)
    timeout_ms: int = Field(default=5000, ge=250, le=30000)


class AgentFinding(BaseModel):
    agent_code: str
    status: AgentStatus
    duration_ms: int = Field(default=0, ge=0)
    risk_signal: float | None = Field(default=None, ge=0, le=100)
    confidence: float | None = Field(default=None, ge=0, le=100)
    evidence_citations: list[EvidenceItem] = Field(default_factory=list)
    unknowns: list[str] = Field(default_factory=list)
    limitations: list[str] = Field(default_factory=list)
    summary: str


class RiskAssessment(BaseModel):
    risk_level: RiskLevel
    experimental_score: float | None = Field(default=None, ge=0, le=100)
    score_formula_version: str = "exp-v1-uncalibrated"
    confidence: float | None = Field(default=None, ge=0, le=100)
    confidence_band: ConfidenceBand = "unverified"
    trust_status: TrustStatus = "unverified"
    component_scores: dict[str, float | None] = Field(default_factory=dict)


class FinalReport(BaseModel):
    id: str
    title: str
    scanner: Literal["website", "message", "email", "media"]
    target_preview: str
    assessment: RiskAssessment
    evidence_citations: list[EvidenceItem] = Field(default_factory=list)
    unknowns: list[str] = Field(default_factory=list)
    limitations: list[str] = Field(default_factory=list)
    recommendations: list[str] = Field(default_factory=list)
    agent_trace: list[AgentFinding] = Field(default_factory=list)
