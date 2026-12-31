"""Part 3 integration endpoints: SMS intake, Social Share-to-Check, and AG-08 correlations."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, Field

from app.agents.cross_channel_correlation.schemas import (
    POSSIBLE_RELATIONSHIP_NOTE,
    CorrelationCandidate,
)
from app.agents.cross_channel_correlation.service import CrossChannelCorrelationService
from app.agents.cross_channel_correlation.tools import (
    InMemoryCorrelationRepository,
    normalize_domain_etld1,
)
from app.core.config import Settings, get_settings
from app.core.security import AuthenticatedUser, get_current_user
from app.integrations.connectors.sms import SmsConnector, analyze_sms_indicators
from app.integrations.connectors.social_share import (
    FacebookShareConnector,
    InstagramShareConnector,
    UnsafeTargetError,
)
from app.services.chrome_link_tokens import chrome_link_service

router = APIRouter(prefix="/integrations", tags=["integrations-part3"])

_CORRELATION_REPO = InMemoryCorrelationRepository()
_CORRELATION_SERVICE = CrossChannelCorrelationService()


def _confidence_band(conf: float | None) -> str:
    if conf is None:
        return "unverified"
    if conf >= 75.0:
        return "high"
    if conf >= 50.0:
        return "moderate"
    return "low"


class SmsIntakeRequest(BaseModel):
    sender_handle: str = Field(default="", max_length=256)
    message_text: str = Field(min_length=1, max_length=20_000)
    received_at: str | None = Field(default=None, max_length=64)
    source_mode: Literal["share_sheet", "explicit_permission", "manual_paste"] = "manual_paste"
    consent_verified: bool = False


class SocialShareRequest(BaseModel):
    platform: Literal["instagram", "facebook", "other_social"] = "instagram"
    shared_url: str = Field(default="", max_length=2048)
    profile_url: str = Field(default="", max_length=2048)
    caption: str = Field(default="", max_length=20_000)
    sender_handle: str = Field(default="", max_length=256)
    media_refs: list[str] = Field(default_factory=list, max_length=10)
    consent_verified: bool = False


class ChromeLinkTokenRequest(BaseModel):
    ttl_hours: int = Field(default=24, ge=1, le=168)


@router.post("/chrome/link-token")
async def issue_chrome_link_token(
    body: ChromeLinkTokenRequest | None = None,
    user: AuthenticatedUser = Depends(get_current_user),
    settings: Settings = Depends(get_settings),
) -> dict[str, Any]:
    ttl_hours = body.ttl_hours if body is not None else 24
    chrome_link_service._vault._settings = settings
    if settings.field_encryption_key.strip():
        chrome_link_service._vault._encryption_key = settings.field_encryption_key.strip()
    return chrome_link_service.issue_token(
        user_id=user.user_id,
        ttl_seconds=ttl_hours * 3600,
    )


@router.post("/chrome/revoke")
async def revoke_chrome_link_token(
    user: AuthenticatedUser = Depends(get_current_user),
) -> dict[str, Any]:
    return chrome_link_service.revoke_user_tokens(user.user_id)


@router.post("/sms/intake")
async def sms_intake(
    body: SmsIntakeRequest,
    user: AuthenticatedUser = Depends(get_current_user),
) -> dict[str, Any]:
    if not body.consent_verified:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Explicit user consent (consent_verified=true) is required for SMS intake.",
        )

    connector = SmsConnector()
    payload = {
        "user_id": user.user_id,
        "sender_handle": body.sender_handle,
        "message_text": body.message_text,
        "received_at": body.received_at or datetime.now(timezone.utc).isoformat(),
        "source_mode": body.source_mode,
        "consent_verified": body.consent_verified,
    }
    item = connector.normalize_payload(payload)
    indicators = analyze_sms_indicators(body.message_text, body.sender_handle)
    result = await connector.route_workflow(item)

    _CORRELATION_REPO.add_candidate(
        CorrelationCandidate(
            scan_id=result.scan_id,
            user_id=user.user_id,
            channel="sms",
            observed_at=item.received_at,
            domains=[normalize_domain_etld1(u) for u in indicators.extracted_urls if normalize_domain_etld1(u)],
            senders=[body.sender_handle] if body.sender_handle.strip() else [],
            phones=indicators.callback_numbers,
        )
    )
    corr = _CORRELATION_SERVICE.analyze(
        user_id=user.user_id,
        task_id=result.scan_id,
        repo=_CORRELATION_REPO,
        require_cross_platform=True,
    )

    return {
        "scan_id": result.scan_id,
        "workflow_used": result.workflow_used,
        "risk_level": result.risk_level,
        "confidence_percent": result.confidence_percent,
        "confidence_band": result.confidence_band,
        "unknowns": result.unknowns,
        "limitations": result.limitations,
        "indicators": {
            "delivery_scam_cues": indicators.delivery_scam_cues,
            "banking_kyc_cues": indicators.banking_kyc_cues,
            "extracted_urls": indicators.extracted_urls,
            "callback_number_count": len(indicators.callback_numbers),
            "sender_anomalies": indicators.sender_anomalies,
            "redacted_text": indicators.redacted_text,
            "evidence_only_note": indicators.evidence_only_note,
        },
        "correlation_hits": {
            "matched_platforms": corr.matched_platforms,
            "shared_indicators": [r.model_dump() for r in corr.shared_indicators],
            "relationship_confidence": corr.relationship_confidence,
            "relationship_label": corr.relationship_label,
            "supporting_evidence": corr.supporting_evidence,
        },
    }


@router.post("/social/share")
async def social_share_intake(
    body: SocialShareRequest,
    user: AuthenticatedUser = Depends(get_current_user),
) -> dict[str, Any]:
    if not body.consent_verified:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Explicit user consent (consent_verified=true) is required for share-to-check.",
        )

    connector = (
        FacebookShareConnector()
        if body.platform == "facebook"
        else InstagramShareConnector()
    )
    try:
        item = connector.normalize_payload(
            {
                "user_id": user.user_id,
                "shared_url": body.shared_url,
                "profile_url": body.profile_url,
                "caption": body.caption,
                "sender_handle": body.sender_handle,
                "media_refs": body.media_refs,
                "social_label": body.platform,
                "consent_verified": body.consent_verified,
            }
        )
    except UnsafeTargetError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Blocked unsafe URL target: {exc}",
        ) from exc

    if not item.consent_verified:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Provide a shared URL, caption, or media reference to analyze.",
        )

    result = await connector.route_workflow(item)

    _CORRELATION_REPO.add_candidate(
        CorrelationCandidate(
            scan_id=result.scan_id,
            user_id=user.user_id,
            channel=body.platform,
            observed_at=item.received_at,
            domains=[normalize_domain_etld1(u) for u in item.extracted_urls if normalize_domain_etld1(u)],
            senders=[body.sender_handle] if body.sender_handle.strip() else [],
        )
    )
    corr = _CORRELATION_SERVICE.analyze(
        user_id=user.user_id,
        task_id=result.scan_id,
        repo=_CORRELATION_REPO,
        require_cross_platform=True,
    )

    return {
        "scan_id": result.scan_id,
        "platform": body.platform,
        "workflow_used": result.workflow_used,
        "risk_level": result.risk_level,
        "confidence_percent": result.confidence_percent,
        "confidence_band": result.confidence_band,
        "extracted_urls": item.extracted_urls,
        "media_refs": item.media_refs,
        "unknowns": result.unknowns,
        "limitations": result.limitations,
        "share_to_check_only": True,
        "scraping_performed": False,
        "correlation_hits": {
            "matched_platforms": corr.matched_platforms,
            "shared_indicators": [r.model_dump() for r in corr.shared_indicators],
            "relationship_confidence": corr.relationship_confidence,
            "relationship_label": corr.relationship_label,
            "supporting_evidence": corr.supporting_evidence,
        },
    }


@router.get("/correlations")
async def get_user_correlations(
    user: AuthenticatedUser = Depends(get_current_user),
) -> dict[str, Any]:
    corr = _CORRELATION_SERVICE.analyze(
        user_id=user.user_id,
        task_id="corr_lookup",
        repo=_CORRELATION_REPO,
        require_cross_platform=True,
    )
    return {
        "status": corr.status,
        "relationship_label": corr.relationship_label,
        "matched_platforms": corr.matched_platforms,
        "shared_indicators": [r.model_dump() for r in corr.shared_indicators],
        "relationship_confidence": corr.relationship_confidence,
        "confidence_band": _confidence_band(corr.relationship_confidence),
        "supporting_evidence": corr.supporting_evidence,
        "unknowns": corr.unknowns,
        "limitations": corr.limitations or [POSSIBLE_RELATIONSHIP_NOTE],
        "summary": corr.summary,
    }
