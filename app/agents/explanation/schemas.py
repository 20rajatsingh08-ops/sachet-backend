"""Pydantic v2 schemas for Agent 10 (Explanation & Recommendation / AG-12)."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field

from app.agents.orchestrator.schemas import AgentFinding, AgentStatus, RiskSummary

EXPLANATION_LIMITATION_NOTE = (
    "This summary cites only upstream evidence; HTTPS, clean caches, or missing data "
    "never guarantee 100% safety. Verify high-stakes decisions independently."
)


class ExplanationInput(BaseModel):
    task_id: str = Field(default="exp_local", min_length=1, max_length=128)
    modality: str = "url"
    agent_findings: list[AgentFinding] = Field(default_factory=list)
    risk_assessment: RiskSummary | None = None
    claimed_brand_or_topic: str = Field(default="", max_length=200)
    threat_indicator_ids: list[str] = Field(default_factory=list)


class EvidenceCitation(BaseModel):
    source_agent: str
    finding_id: str
    excerpt: str
    verified: bool
    reliability: Literal["A", "B", "C"] = "B"


class AlternativeOption(BaseModel):
    name: str
    official_url: str
    reason: str
    tradeoffs: str
    limitations: str = (
        "Always confirm you are on the exact official domain; HTTPS alone does not prove trust."
    )


class ExplanationOutput(BaseModel):
    agent_code: str = "AG-12"
    status: AgentStatus
    summary: str
    why_it_matters: str
    potential_consequences: list[str] = Field(default_factory=list)
    recommended_actions: list[str] = Field(default_factory=list)
    confirmed_findings: list[str] = Field(default_factory=list)
    indicators: list[str] = Field(default_factory=list)
    unknowns: list[str] = Field(default_factory=list)
    limitations: list[str] = Field(default_factory=lambda: [EXPLANATION_LIMITATION_NOTE])
    citations: list[EvidenceCitation] = Field(default_factory=list)
    dropped_unverified_citations: list[str] = Field(default_factory=list)
    safer_alternatives: list[AlternativeOption] = Field(default_factory=list)
    generation_backend: str = "deterministic_fallback"
