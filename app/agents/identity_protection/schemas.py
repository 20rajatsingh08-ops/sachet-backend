"""Pydantic v2 schemas for Agent 3 (Digital Identity Protection / AG-09)."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field

from app.agents.orchestrator.schemas import AgentStatus, EvidenceItem, RiskLevel

ANONYMITY_REFUSAL_NOTE = (
    "SACHET refuses to deanonymize or identify anonymous individuals without "
    "reliable, lawful evidence and authorization."
)
IDENTITY_LIMITATION_NOTE = (
    "Lookalike similarity and domain metadata are supporting evidence only, not proof of intent or identity."
)


class IdentityCheckInput(BaseModel):
    task_id: str = Field(default="id_local", min_length=1, max_length=128)
    claimed_org: str = Field(default="", max_length=160)
    sender_email: str = Field(default="", max_length=320)
    display_name: str = Field(default="", max_length=200)
    domain: str = Field(default="", max_length=256)
    reply_to_domain: str | None = Field(default=None, max_length=256)
    allowlist_domains: dict[str, str] = Field(default_factory=dict)
    include_dns_rdap: bool = True
    deanonymization_requested: bool = False


class SimilarityMatch(BaseModel):
    claimed_domain: str
    observed_domain: str
    normalized_observed: str
    levenshtein_distance: int = Field(ge=0)
    jaro_winkler_similarity: float = Field(ge=0.0, le=1.0)
    tld_swap: bool = False
    homoglyph_detected: bool = False
    match_kind: Literal["exact_match", "homoglyph", "typosquat", "tld_swap", "low_similarity"]


class HeaderMismatch(BaseModel):
    mismatch_type: Literal[
        "display_name_brand_spoof",
        "sender_reply_to_mismatch",
        "claimed_org_domain_mismatch",
        "free_mail_org_impersonation",
    ]
    severity: RiskLevel
    detail: str
    verified_org_mismatch: bool = False


class DomainVerificationMeta(BaseModel):
    dns_status: Literal["ok", "partial", "unknown"] = "unknown"
    has_mx: bool | None = None
    has_spf: bool | None = None
    has_txt: bool | None = None
    has_caa: bool | None = None
    rdap_status: Literal["ok", "unknown"] = "unknown"
    domain_age_days: int | None = Field(default=None, ge=0)
    note: str = ""


class IdentityFindingOutput(BaseModel):
    agent_code: str = "AG-09"
    status: AgentStatus
    mismatches: list[HeaderMismatch] = Field(default_factory=list)
    similarities: list[SimilarityMatch] = Field(default_factory=list)
    domain_verification: DomainVerificationMeta = Field(default_factory=DomainVerificationMeta)
    anonymity_refused: bool = False
    risk_signal: float | None = Field(default=None, ge=0.0, le=100.0)
    confidence: float | None = Field(default=None, ge=0.0, le=100.0)
    evidence_citations: list[EvidenceItem] = Field(default_factory=list)
    unknowns: list[str] = Field(default_factory=list)
    limitations: list[str] = Field(default_factory=lambda: [IDENTITY_LIMITATION_NOTE])
    summary: str
