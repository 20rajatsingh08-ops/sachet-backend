"""Pydantic v2 schemas for Agent 7 (Historical Threat Intelligence / AG-11)."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field

from app.agents.orchestrator.schemas import AgentStatus

IndicatorKind = Literal["domain", "url", "ip", "file_hash"]
ReliabilityGrade = Literal["A", "B", "C"]
ProviderErrorCode = Literal[
    "missing_api_key",
    "rate_limited",
    "timeout",
    "http_error",
    "parse_error",
    "unavailable",
]

NO_MATCH_IS_NOT_SAFE_NOTE = (
    "Absence of a match in historical threat-intelligence feeds never proves an indicator is safe."
)


class IndicatorQuery(BaseModel):
    indicator: str = Field(min_length=1, max_length=2048)
    kind: IndicatorKind
    task_id: str = Field(default="intel_local", min_length=1, max_length=128)
    timeout_seconds: float = Field(default=4.0, gt=0.1, le=15.0)
    stale_after_days: int = Field(default=30, ge=1, le=365)
    include_enrichment: bool = True


class FreshnessMeta(BaseModel):
    observed_at: str | None = None
    age_days: int | None = Field(default=None, ge=0)
    is_stale: bool = False
    decay_factor: float = Field(default=1.0, ge=0.0, le=1.0)
    cache_hit: bool = False
    ttl_seconds: int = Field(default=1800, ge=0)


class SourceHit(BaseModel):
    source: str
    indicator_kind: IndicatorKind
    matched: bool
    verdict: Literal["malicious", "suspicious", "clean_cache_only", "informational", "unknown"]
    reliability_grade: ReliabilityGrade = "B"
    raw_score: float = Field(default=0.0, ge=0.0, le=100.0)
    weighted_score: float = Field(default=0.0, ge=0.0, le=100.0)
    freshness: FreshnessMeta = Field(default_factory=FreshnessMeta)
    details: str = ""
    reference_id: str = ""


class ProviderError(BaseModel):
    source: str
    code: ProviderErrorCode
    message: str
    retryable: bool = False


class ThreatIntelOutput(BaseModel):
    agent_code: str = "AG-11"
    status: AgentStatus
    indicator_kind: IndicatorKind
    indicator_digest: str
    matched: bool = False
    no_match_is_not_safe: Literal[True] = True
    hits: list[SourceHit] = Field(default_factory=list)
    provider_errors: list[ProviderError] = Field(default_factory=list)
    enrichment: dict[str, str | int | None] = Field(default_factory=dict)
    risk_signal: float | None = Field(default=None, ge=0.0, le=100.0)
    confidence: float | None = Field(default=None, ge=0.0, le=100.0)
    unknowns: list[str] = Field(default_factory=list)
    limitations: list[str] = Field(default_factory=lambda: [NO_MATCH_IS_NOT_SAFE_NOTE])
    summary: str
