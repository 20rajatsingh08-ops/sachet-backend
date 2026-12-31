"""AI Tool Alternative Recommendation Workflow with Agent 5 redacted prompt handoff."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field

from app.agents.ai_platform_advisor.schemas import DataSensitivity, PlatformPolicyQuery
from app.agents.ai_platform_advisor.service import AiPlatformAdvisorService
from app.agents.privacy_guardian.schemas import PrivacyScanInput
from app.agents.privacy_guardian.service import PrivacyGuardianService
from app.core.logging import get_logger
from app.services.recommendations.registry import (
    AI_ALTERNATIVES_REGISTRY,
    REGISTRY_LAST_REVIEWED_AT,
)
from app.services.recommendations.schemas import (
    HTTPS_NOT_TRUST_NOTE,
    NO_100_SAFE_AI_NOTE,
    AiAlternativeOption,
    AlternativeEvidence,
    RecommendationResult,
)
from app.services.recommendations.tools import (
    enforce_recommendation_guardrails,
    filter_verified_ai_alternatives,
)

logger = get_logger("cyberguard.recommendations.ai_alternatives")

SensitivityTier = Literal["public", "internal", "confidential", "regulated"]

_SENSITIVITY_MAP: dict[SensitivityTier, DataSensitivity] = {
    "public": "low",
    "internal": "moderate",
    "confidential": "high",
    "regulated": "restricted",
}


class AiAlternativeRequest(BaseModel):
    task_id: str = Field(default="ai_alt_local", min_length=1, max_length=128)
    selected_platform: str = Field(min_length=1, max_length=120)
    selected_tier: Literal["consumer", "enterprise"] = "consumer"
    intended_task_summary: str = Field(default="", max_length=2000)
    raw_prompt_or_document: str = Field(default="", max_length=30_000)
    data_sensitivity: SensitivityTier = "internal"
    has_uploaded_files: bool = False


class AiPolicyComparisonRow(BaseModel):
    platform_name: str
    tier: Literal["consumer", "enterprise"]
    training_policy: str
    retention_policy: str
    opt_out_available: bool
    deletion_policy: str
    file_handling_policy: str
    retrieved_at: str


class RedactedPromptHandoff(BaseModel):
    sanitized_prompt: str
    entity_count: int = 0
    redacted_categories: list[str] = Field(default_factory=list)
    ready_to_copy: bool = False
    notice: str = (
        "Sanitized locally via Privacy Guardian (AG-10). Never paste unredacted secrets into external AI."
    )


class AiAlternativeBundle(BaseModel):
    recommendation: RecommendationResult
    policy_comparisons: list[AiPolicyComparisonRow] = Field(default_factory=list)
    handoff: RedactedPromptHandoff
    selected_platform_status: Literal["known", "unknown"] = "known"


def _is_training_by_default(opt: AiAlternativeOption) -> bool:
    lower = opt.training_policy.lower()
    return (
        opt.tier == "consumer"
        or "may train" in lower
        or ("not used for training" not in lower and "excluded" not in lower and "do not leave" not in lower)
    )


def recommend_ai_alternatives(
    req: AiAlternativeRequest,
    *,
    advisor_service: AiPlatformAdvisorService | None = None,
    privacy_service: PrivacyGuardianService | None = None,
) -> AiAlternativeBundle:
    """Compare grounded AI policies, filter by sensitivity, and produce redacted prompt handoff."""
    active_advisor = advisor_service or AiPlatformAdvisorService()
    active_privacy = privacy_service or PrivacyGuardianService()

    # Step 1: Mandatory local Agent 5 (Privacy Guardian) redaction for safe handoff & task summary.
    raw_handoff_input = req.raw_prompt_or_document or req.intended_task_summary
    privacy_out = active_privacy.analyze(
        PrivacyScanInput(
            task_id=req.task_id,
            prompt=raw_handoff_input,
            local_only=True,
        )
    )
    sanitized_summary = active_privacy.analyze(
        PrivacyScanInput(task_id=f"{req.task_id}-sum", prompt=req.intended_task_summary, local_only=True)
    ).redaction.redacted_text

    handoff = RedactedPromptHandoff(
        sanitized_prompt=privacy_out.redaction.safer_prompt or privacy_out.redaction.redacted_text,
        entity_count=len(privacy_out.redaction.entities),
        redacted_categories=sorted(privacy_out.redaction.entity_counts.keys()),
        ready_to_copy=bool(privacy_out.redaction.redacted_text.strip()),
    )

    # Step 2: Query Agent 6 (pgvector/policy snapshots) with sanitized summary only.
    advisor_out = active_advisor.analyze(
        PlatformPolicyQuery(
            task_id=req.task_id,
            platform_name=req.selected_platform,
            tier=req.selected_tier,
            task_summary=sanitized_summary,
            data_sensitivity=_SENSITIVITY_MAP[req.data_sensitivity],
            compare_with="enterprise-api-zdr",
        )
    )

    unknowns = list(advisor_out.unknowns)
    selected_status: Literal["known", "unknown"] = (
        "unknown" if advisor_out.status == "unknown" else "known"
    )
    if selected_status == "unknown":
        unknowns.append(
            f"No verified policy record found for '{req.selected_platform}'; surfaced curated enterprise/local alternatives."
        )

    # Step 3 & 4: Filter curated registry by data sensitivity (exclude consumer/training-by-default for confidential/regulated).
    verified_pool = filter_verified_ai_alternatives(AI_ALTERNATIVES_REGISTRY)
    if req.data_sensitivity in {"confidential", "regulated"}:
        selected_alts = [
            opt
            for opt in verified_pool
            if opt.tier == "enterprise" and not _is_training_by_default(opt)
        ]
    else:
        selected_alts = list(verified_pool)

    if req.has_uploaded_files and req.data_sensitivity in {"confidential", "regulated"}:
        unknowns.append(
            "Uploaded files carry higher retention exposure; prefer local open-weight execution or explicit DPA ZDR."
        )

    comparisons = [
        AiPolicyComparisonRow(
            platform_name=opt.platform_name,
            tier=opt.tier,
            training_policy=opt.training_policy,
            retention_policy=opt.retention_policy,
            opt_out_available=opt.opt_out_available,
            deletion_policy=opt.deletion_policy,
            file_handling_policy=opt.file_handling_policy,
            retrieved_at=opt.retrieved_at,
        )
        for opt in selected_alts
    ]

    citations = [
        AlternativeEvidence(
            source_name=opt.platform_name,
            source_url=opt.official_policy_url,
            retrieved_at=opt.retrieved_at or REGISTRY_LAST_REVIEWED_AT,
            verified=True,
            limitations=opt.limitations,
        )
        for opt in selected_alts
    ]

    result = RecommendationResult(
        task_id=req.task_id,
        category="ai_chat",
        website_alternatives=[],
        ai_alternatives=selected_alts,
        unknowns=unknowns,
        limitations=[NO_100_SAFE_AI_NOTE, HTTPS_NOT_TRUST_NOTE],
        evidence_citations=citations,
        redacted_handoff_ready=handoff.ready_to_copy,
        https_alone_is_not_trust_proof=True,
        no_ai_platform_is_100_percent_safe=True,
    )
    enforce_recommendation_guardrails(result)

    logger.info(
        "recommendations.ai_alternatives.done",
        extra={
            "extra_fields": {
                "task_id": req.task_id,
                "sensitivity": req.data_sensitivity,
                "alt_count": len(selected_alts),
                "redacted_entities": handoff.entity_count,
                "selected_status": selected_status,
            }
        },
    )

    return AiAlternativeBundle(
        recommendation=result,
        policy_comparisons=comparisons,
        handoff=handoff,
        selected_platform_status=selected_status,
    )
