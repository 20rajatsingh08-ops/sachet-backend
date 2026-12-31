"""Pydantic v2 schemas for Agent 9 (Risk Assessment) — strictly separating risk and confidence."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field, model_validator

from app.agents.orchestrator.schemas import EvidenceItem

RiskTier = Literal["low", "medium", "high", "critical", "insufficient_data"]
ConfidenceTier = Literal["high", "moderate", "low", "unverified"]

UNCALIBRATED_WARNING = (
    "Experimental formula R = 0.30T + 0.25B + 0.20I + 0.15C + 0.10S is an uncalibrated "
    "hypothesis and requires benchmark validation before automated enforcement."
)

FORMULA_WEIGHTS: dict[str, float] = {
    "T": 0.30,  # Threat Intelligence
    "B": 0.25,  # Behavioral / Language cues
    "I": 0.20,  # Identity / Infrastructure
    "C": 0.15,  # Content / Media anomalies
    "S": 0.10,  # Secret / Privacy exposure
}


class ComponentScores(BaseModel):
    """Individual factor scores (0..100). None means unknown/unavailable (never zero-fill)."""

    T: float | None = Field(default=None, ge=0.0, le=100.0)
    B: float | None = Field(default=None, ge=0.0, le=100.0)
    I: float | None = Field(default=None, ge=0.0, le=100.0)
    C: float | None = Field(default=None, ge=0.0, le=100.0)
    S: float | None = Field(default=None, ge=0.0, le=100.0)

    def as_dict(self) -> dict[str, float | None]:
        return {"T": self.T, "B": self.B, "I": self.I, "C": self.C, "S": self.S}


class CalibrationMeta(BaseModel):
    formula_version: str = "exp-v1"
    status: Literal["uncalibrated_hypothesis", "calibrated"] = "uncalibrated_hypothesis"
    weights: dict[str, float] = Field(default_factory=lambda: dict(FORMULA_WEIGHTS))
    active_weight_sum: float = Field(default=0.0, ge=0.0, le=1.0)
    benchmark_validated: bool = False
    warning: str = UNCALIBRATED_WARNING


class ConfidenceBreakdown(BaseModel):
    """Confidence is computed independently from risk score/tier."""

    score: float = Field(ge=0.0, le=100.0)
    band: ConfidenceTier = "unverified"
    coverage_ratio: float = Field(ge=0.0, le=1.0)
    agreement_score: float = Field(ge=0.0, le=100.0)
    missing_data_penalty: float = Field(ge=0.0, le=100.0)
    stale_penalty: float = Field(default=0.0, ge=0.0, le=100.0)


class RiskAssessmentOutput(BaseModel):
    agent_code: str = "AG-09"
    risk_level: RiskTier
    risk_score: float | None = Field(default=None, ge=0.0, le=100.0)
    confidence: ConfidenceBreakdown
    components: ComponentScores
    calibration: CalibrationMeta = Field(default_factory=CalibrationMeta)
    deduplicated_evidence: list[EvidenceItem] = Field(default_factory=list)
    dropped_duplicate_count: int = Field(default=0, ge=0)
    unknowns: list[str] = Field(default_factory=list)
    limitations: list[str] = Field(default_factory=lambda: [UNCALIBRATED_WARNING])
    summary: str

    @model_validator(mode="after")
    def enforce_insufficient_data_consistency(self) -> RiskAssessmentOutput:
        if self.risk_level == "insufficient_data" and self.risk_score is not None:
            raise ValueError("risk_score must be None when risk_level='insufficient_data'.")
        return self
