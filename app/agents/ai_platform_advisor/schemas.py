"""Pydantic v2 schemas for Agent 6 (AI Platform Privacy Advisor)."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field

from app.agents.orchestrator.schemas import AgentStatus, EvidenceItem

PlatformTier = Literal["consumer", "enterprise"]
DataSensitivity = Literal["low", "moderate", "high", "restricted"]

NEVER_100_SAFE_NOTE = (
    "No AI platform is 100% safe; always verify current official retention, training opt-out, "
    "and deletion policies before sharing sensitive data."
)


class PlatformPolicyQuery(BaseModel):
    task_id: str = Field(default="adv_local", min_length=1, max_length=128)
    platform_name: str = Field(min_length=1, max_length=120)
    tier: PlatformTier = "consumer"
    task_summary: str = Field(default="", max_length=2000)
    data_sensitivity: DataSensitivity = "moderate"
    compare_with: str | None = Field(default=None, max_length=120)


class PolicyClauseEvidence(BaseModel):
    chunk_id: str
    platform_id: str
    topic: str
    snippet: str
    source_url: str
    retrieved_at: str
    source_date: str
    score: float = Field(default=0.0, ge=0.0, le=1.0)
    limitations: str = NEVER_100_SAFE_NOTE


class PolicyDiff(BaseModel):
    dimension: str
    primary_value: str
    comparison_value: str
    safer_choice_note: str


class AdvisorFindingOutput(BaseModel):
    agent_code: str = "AG-08"
    status: AgentStatus
    platform_name: str
    tier: PlatformTier
    never_100_percent_safe: Literal[True] = True
    policy_evidence: list[PolicyClauseEvidence] = Field(default_factory=list)
    diffs: list[PolicyDiff] = Field(default_factory=list)
    recommended_alternatives: list[str] = Field(default_factory=list)
    risk_signal: float | None = Field(default=None, ge=0.0, le=100.0)
    confidence: float | None = Field(default=None, ge=0.0, le=100.0)
    evidence_citations: list[EvidenceItem] = Field(default_factory=list)
    unknowns: list[str] = Field(default_factory=list)
    limitations: list[str] = Field(default_factory=lambda: [NEVER_100_SAFE_NOTE])
    summary: str
