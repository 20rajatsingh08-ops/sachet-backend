"""Shared Pydantic v2 schemas for the Master AI Orchestrator and AG-01..AG-12."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Literal

from pydantic import BaseModel, Field, model_validator

InputModality = Literal["url", "email", "sms", "media", "document", "ai_prompt"]
AgentStatus = Literal["pending", "running", "complete", "skipped", "failed", "unknown"]
RiskLevel = Literal["critical", "high", "medium", "low", "unknown"]
ConfidenceBand = Literal["high", "moderate", "low", "unverified"]
TrustStatus = Literal["unknown", "unverified", "evidence-only", "verified"]

MANUAL_ACTION_NOTICE = (
    "SACHET never executes automatic account changes, email deletions, or financial transactions."
)
NO_GUARANTEE_LIMITATION = (
    "No single model, scan, or absence of threat-intel match can guarantee 100% safety."
)


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


class EvidenceItem(BaseModel):
    id: str = Field(min_length=1, max_length=128)
    label: str = Field(min_length=1, max_length=200)
    detail: str = Field(min_length=1, max_length=2000)
    severity: RiskLevel
    source: str = Field(min_length=1, max_length=120)
    reliability: Literal["A", "B", "C"] = "B"
    observed_at: str = Field(default_factory=_utc_now_iso)


class AgentFinding(BaseModel):
    agent_code: str = Field(pattern=r"^AG-(?:0[1-9]|1[0-2])$")
    status: AgentStatus
    duration_ms: int = Field(default=0, ge=0)
    risk_signal: float | None = Field(default=None, ge=0, le=100)
    confidence: float | None = Field(default=None, ge=0, le=100)
    evidence_citations: list[EvidenceItem] = Field(default_factory=list)
    unknowns: list[str] = Field(default_factory=list)
    limitations: list[str] = Field(default_factory=list)
    summary: str = Field(min_length=1, max_length=2000)

    @model_validator(mode="after")
    def preserve_uncertainty_on_non_complete(self) -> AgentFinding:
        """Never allow unknown/failed findings to mask uncertainty with a risk_signal=0/safe claim."""
        if self.status in {"unknown", "failed"}:
            if self.risk_signal == 0.0:
                raise ValueError(
                    f"Finding with status='{self.status}' must set risk_signal=None, not 0."
                )
            if not self.unknowns and not self.limitations:
                raise ValueError(
                    f"Finding with status='{self.status}' must record at least one unknown or limitation."
                )
        return self


class RiskSummary(BaseModel):
    """Keeps risk classification strictly separated from confidence and trust status."""

    risk_level: RiskLevel
    experimental_score: float | None = Field(default=None, ge=0, le=100)
    confidence_percent: float | None = Field(default=None, ge=0, le=100)
    confidence_band: ConfidenceBand = "unverified"
    trust_status: TrustStatus = "unverified"
    score_formula_version: str = "exp-v1 (uncalibrated)"
    component_scores: dict[str, float | None] = Field(
        default_factory=lambda: {
            "T_threat_intel": None,
            "B_behavioral_language": None,
            "I_identity_infra": None,
            "C_content_media": None,
            "S_secret_privacy": None,
        }
    )

    @model_validator(mode="after")
    def enforce_unknown_trust_separation(self) -> RiskSummary:
        if self.risk_level == "unknown" and self.trust_status == "verified":
            raise ValueError("An 'unknown' risk_level cannot carry trust_status='verified'.")
        return self


class OrchestratorState(BaseModel):
    """Mutable workflow state passed through LangGraph orchestrator nodes."""

    task_id: str = Field(min_length=1, max_length=128)
    user_id: str = Field(min_length=1, max_length=128)
    workspace_id: str = Field(default="default", max_length=128)
    modality: InputModality
    sanitized_payload: str = ""
    metadata: dict[str, str | int | bool] = Field(default_factory=dict)
    agent_statuses: dict[str, AgentStatus] = Field(default_factory=dict)
    findings: list[AgentFinding] = Field(default_factory=list)
    evidence_citations: list[EvidenceItem] = Field(default_factory=list)
    unknowns: list[str] = Field(default_factory=list)
    limitations: list[str] = Field(default_factory=lambda: [NO_GUARANTEE_LIMITATION])
    errors: list[str] = Field(default_factory=list)
    human_approval_required: bool = False
    human_approved: bool = False
    started_at: str = Field(default_factory=_utc_now_iso)
    completed_at: str | None = None


class FinalReportPayload(BaseModel):
    """Final orchestrator report payload preserving separate risk, confidence, and unknowns."""

    id: str = Field(min_length=1, max_length=128)
    task_id: str = Field(min_length=1, max_length=128)
    title: str = Field(min_length=1, max_length=240)
    modality: InputModality
    target_preview: str = Field(min_length=1, max_length=512)
    risk_summary: RiskSummary
    confidence_percent: float | None = Field(default=None, ge=0, le=100)
    evidence_citations: list[EvidenceItem] = Field(default_factory=list)
    unknowns: list[str] = Field(default_factory=list)
    limitations: list[str] = Field(default_factory=lambda: [NO_GUARANTEE_LIMITATION])
    recommendations: list[str] = Field(default_factory=list)
    agent_trace: list[AgentFinding] = Field(default_factory=list)
    manual_action_notice: str = MANUAL_ACTION_NOTICE
