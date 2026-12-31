"""Recommendation endpoints for safer websites and AI platforms."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends
from pydantic import BaseModel, Field

from app.agents.orchestrator.schemas import AgentFinding
from app.core.logging import get_logger, scrub_text
from app.core.security import AuthenticatedUser, get_current_user
from app.repositories.policy_repo import AiPlatformComparisonRepository
from app.services.recommendations.ai_alternatives import (
    AiAlternativeBundle,
    AiAlternativeRequest,
    recommend_ai_alternatives,
)
from app.services.recommendations.schemas import RecommendationResult
from app.services.recommendations.website_alternatives import (
    WebsiteComparisonSummary,
    recommend_website_alternatives,
)

router = APIRouter(prefix="/recommendations", tags=["recommendations"])
logger = get_logger("cyberguard.api.recommendations")


class WebsiteRecommendationRequest(BaseModel):
    url: str = Field(min_length=1, max_length=2048)
    page_title: str = Field(default="", max_length=200)
    claimed_brand: str = Field(default="", max_length=120)
    risk_level: str = Field(default="unknown", max_length=32)
    suspicious_indicators: list[str] = Field(default_factory=list)


class WebsiteRecommendationResponse(BaseModel):
    result: RecommendationResult
    summary: WebsiteComparisonSummary


class AiRecommendationResponse(BaseModel):
    bundle: AiAlternativeBundle
    comparisonSnapshot: dict[str, Any] = Field(default_factory=dict)


@router.post("/websites", response_model=WebsiteRecommendationResponse)
async def recommend_websites(
    body: WebsiteRecommendationRequest,
    user: AuthenticatedUser = Depends(get_current_user),
) -> WebsiteRecommendationResponse:
    synthetic_findings: list[AgentFinding] = []
    if body.suspicious_indicators or body.claimed_brand:
        synthetic_findings.append(
            AgentFinding(
                agent_code="AG-02",
                status="complete",
                risk_signal=85.0 if body.risk_level in {"high", "critical"} else 50.0,
                confidence=80.0,
                summary=scrub_text(
                    f"{body.claimed_brand} {'; '.join(body.suspicious_indicators)}".strip()
                    or "Website flagged for review."
                ),
            )
        )

    result, summary = recommend_website_alternatives(
        task_id=f"rec_web_{user.user_id[:8]}",
        normalized_url=body.url,
        upstream_findings=synthetic_findings,
        page_title=body.page_title or body.claimed_brand,
    )

    logger.info(
        "Website alternative recommendation requested",
        extra={
            "extra_fields": {
                "user_id": user.user_id,
                "risk_level": body.risk_level,
                "purpose": summary.purpose,
                "url_preview": scrub_text(body.url)[:80],
            }
        },
    )
    return WebsiteRecommendationResponse(result=result, summary=summary)


@router.post("/ai-tools", response_model=AiRecommendationResponse)
async def recommend_ai_tools(
    body: AiAlternativeRequest,
    user: AuthenticatedUser = Depends(get_current_user),
) -> AiRecommendationResponse:
    bundle = recommend_ai_alternatives(body)

    repo = AiPlatformComparisonRepository()
    selected_ids = [row.platform_name for row in bundle.policy_comparisons]
    snapshot = await repo.save_snapshot(
        user_id=user.user_id,
        task_kind=body.intended_task_summary[:48] or "general",
        sensitivity_level=body.data_sensitivity,
        selected_policy_ids=selected_ids,
        summary_note=scrub_text(
            f"Compared {len(selected_ids)} AI tiers for sensitivity={body.data_sensitivity}; "
            f"selected={body.selected_platform or 'unspecified'}."
        ),
    )

    logger.info(
        "AI alternative recommendation completed",
        extra={
            "extra_fields": {
                "user_id": user.user_id,
                "sensitivity": body.data_sensitivity,
                "comparison_count": len(selected_ids),
                "snapshot_id": snapshot.get("id"),
            }
        },
    )
    return AiRecommendationResponse(bundle=bundle, comparisonSnapshot=snapshot)
