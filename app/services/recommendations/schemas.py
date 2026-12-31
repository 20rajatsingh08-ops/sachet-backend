"""Pydantic v2 schemas for Website & AI Alternative Recommendation Engine."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field

WebsitePurposeCategory = Literal[
    "banking",
    "cloud_storage",
    "code_hosting",
    "email",
    "ai_chat",
    "productivity",
    "security_tool",
    "general_unknown",
]

HTTPS_NOT_TRUST_NOTE = (
    "HTTPS only encrypts transport; it never proves a website or service is trustworthy."
)
NO_100_SAFE_AI_NOTE = (
    "No AI platform is 100% safe; always redact secrets and review current retention policies."
)


class AlternativeEvidence(BaseModel):
    source_name: str = Field(min_length=1, max_length=120)
    source_url: str = Field(min_length=4, max_length=512)
    retrieved_at: str = Field(min_length=4, max_length=64)
    verified: bool = True
    limitations: str = HTTPS_NOT_TRUST_NOTE


class WebsiteAlternativeOption(BaseModel):
    name: str = Field(min_length=1, max_length=160)
    official_url: str = Field(min_length=8, max_length=512)
    purpose_match: WebsitePurposeCategory
    reputation_summary: str = Field(min_length=4, max_length=600)
    privacy_summary: str = Field(min_length=4, max_length=600)
    tradeoffs: str = Field(min_length=4, max_length=600)
    https_note: str = HTTPS_NOT_TRUST_NOTE
    evidence: list[AlternativeEvidence] = Field(default_factory=list)


class AiAlternativeOption(BaseModel):
    platform_name: str = Field(min_length=1, max_length=160)
    tier: Literal["consumer", "enterprise"]
    official_policy_url: str = Field(min_length=8, max_length=512)
    training_policy: str
    retention_policy: str
    opt_out_available: bool
    deletion_policy: str
    file_handling_policy: str
    retrieved_at: str
    limitations: str = NO_100_SAFE_AI_NOTE
    never_100_percent_safe: Literal[True] = True


class RecommendationResult(BaseModel):
    task_id: str = Field(default="rec_local", min_length=1, max_length=128)
    category: WebsitePurposeCategory = "general_unknown"
    website_alternatives: list[WebsiteAlternativeOption] = Field(default_factory=list)
    ai_alternatives: list[AiAlternativeOption] = Field(default_factory=list)
    unknowns: list[str] = Field(default_factory=list)
    limitations: list[str] = Field(
        default_factory=lambda: [HTTPS_NOT_TRUST_NOTE, NO_100_SAFE_AI_NOTE]
    )
    evidence_citations: list[AlternativeEvidence] = Field(default_factory=list)
    redacted_handoff_ready: bool = False
    https_alone_is_not_trust_proof: Literal[True] = True
    no_ai_platform_is_100_percent_safe: Literal[True] = True
