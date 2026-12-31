"""Unified Social Media Share-to-Check connector (Instagram, Facebook, optional other_social)."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from app.core.logging import scrub_text
from app.integrations.connectors.base import (
    BaseIntegrationConnector,
    extract_urls,
    log_connector_event,
)
from app.integrations.connectors.dispatcher import dispatch_intake_item
from app.integrations.connectors.registry import register_connector
from app.integrations.connectors.schemas import (
    ConnectorResult,
    IntegrationPlatform,
    NormalizedIntakeItem,
)
from app.integrations.safe_fetcher import UnsafeTargetError, validate_public_url

_DISALLOWED_PRIVATE_KEYS = frozenset({"password", "cookies", "session_cookie", "private_dm_dump"})
_MEDIA_UNCERTAINTY_NOTE = (
    "Screenshot/media authenticity uses multi-signal indicators; "
    "no single-model verdict is treated as definitive proof."
)


def validate_social_urls(urls: list[str]) -> list[str]:
    """Validate all shared social URLs against SSRF, private-IP, and metadata rules."""
    validated: list[str] = []
    seen: set[str] = set()
    for raw in urls:
        clean = raw.strip()
        if not clean:
            continue
        safe_url = validate_public_url(clean)
        if safe_url not in seen:
            seen.add(safe_url)
            validated.append(safe_url)
    return validated


class SocialShareConnector(BaseIntegrationConnector):
    """Strictly share-to-check connector for user-submitted social URLs, captions, and screenshots."""

    platform: IntegrationPlatform = IntegrationPlatform.INSTAGRAM

    def validate_consent(self, payload: dict[str, Any]) -> bool:
        if payload.get("consent_verified") is not True:
            return False
        if payload.get("is_private_dm") is True:
            return False
        if any(k in payload for k in _DISALLOWED_PRIVATE_KEYS):
            return False

        has_url = bool(str(payload.get("shared_url") or payload.get("profile_url") or "").strip())
        has_caption = bool(str(payload.get("caption") or payload.get("text") or "").strip())
        media_refs = payload.get("media_refs") or []
        has_media = isinstance(media_refs, list) and any(str(m).strip() for m in media_refs)
        return has_url or has_caption or has_media

    def normalize_payload(self, raw_payload: dict[str, Any]) -> NormalizedIntakeItem:
        consent_ok = self.validate_consent(raw_payload)
        raw_url = str(raw_payload.get("shared_url") or raw_payload.get("profile_url") or "").strip()
        caption = scrub_text(str(raw_payload.get("caption") or raw_payload.get("text") or "").strip())
        handle = scrub_text(
            str(raw_payload.get("sender_handle") or raw_payload.get("author_handle") or "").strip()
        )
        raw_media = raw_payload.get("media_refs") or []
        media_refs = (
            [str(m).strip() for m in raw_media if str(m).strip()]
            if isinstance(raw_media, list)
            else []
        )

        candidate_urls: list[str] = []
        if raw_url:
            candidate_urls.append(raw_url)
        candidate_urls.extend(extract_urls(caption))
        validated_urls = validate_social_urls(candidate_urls)

        social_label = str(
            raw_payload.get("social_label") or self.platform.value
        ).strip() or self.platform.value
        if social_label not in {"instagram", "facebook", "other_social"}:
            social_label = "other_social"

        received_at = str(
            raw_payload.get("received_at") or datetime.now(timezone.utc).isoformat()
        )
        msg_id = str(
            raw_payload.get("external_message_id")
            or f"soc_{abs(hash((social_label, raw_url, caption[:40], received_at))) % 10_000_000}"
        )

        return NormalizedIntakeItem(
            platform=self.platform,
            external_message_id=msg_id,
            user_id=str(raw_payload["user_id"]) if raw_payload.get("user_id") else None,
            sender_handle=handle,
            sender_display_name=str(raw_payload.get("sender_display_name") or "").strip(),
            text_content=caption,
            extracted_urls=validated_urls,
            media_refs=media_refs,
            metadata={
                "social_platform_label": social_label,
                "share_to_check_only": True,
                "private_dms_accessed": False,
                "scraping_performed": False,
            },
            received_at=received_at,
            consent_verified=consent_ok,
        )

    async def route_workflow(self, item: NormalizedIntakeItem) -> ConnectorResult:
        if not item.consent_verified:
            raise PermissionError(
                "Explicit user consent and share-to-check payload are required."
            )
        if item.extracted_urls:
            validate_social_urls(item.extracted_urls)

        result = await dispatch_intake_item(item)
        unknowns = list(result.unknowns)
        limitations = list(result.limitations)

        if result.workflow_used == "media_scan":
            if _MEDIA_UNCERTAINTY_NOTE not in unknowns:
                unknowns.append(_MEDIA_UNCERTAINTY_NOTE)
            if _MEDIA_UNCERTAINTY_NOTE not in limitations:
                limitations.append(_MEDIA_UNCERTAINTY_NOTE)

        updated = result.model_copy(
            update={
                "unknowns": list(dict.fromkeys(unknowns)),
                "limitations": list(dict.fromkeys(limitations)),
            }
        )
        updated = updated.model_copy(update={"reply_text": self.format_reply(updated)})

        log_connector_event(
            "social_share.intake.processed",
            platform=self.platform,
            extra={
                "workflow_used": updated.workflow_used,
                "risk_level": updated.risk_level,
                "scan_id": updated.scan_id,
            },
        )
        return updated

    def format_reply(self, result: ConnectorResult) -> str:
        conf = (
            f"{round(result.confidence_percent)}% ({result.confidence_band})"
            if result.confidence_percent is not None
            else "Unverified"
        )
        return (
            f"SACHET (Social Share-to-Check)\n"
            f"Workflow: {result.workflow_used}\n"
            f"Risk Level: {result.risk_level.upper()}\n"
            f"Confidence: {conf}\n"
            f"Summary: {result.summary}\n"
            f"Notice: Missing threat-intel match does not mean safe.\n"
            f"Next Step: Verify the official profile or brand directly before clicking links or sending funds."
        )


class InstagramShareConnector(SocialShareConnector):
    platform = IntegrationPlatform.INSTAGRAM


class FacebookShareConnector(SocialShareConnector):
    platform = IntegrationPlatform.FACEBOOK


register_connector(IntegrationPlatform.INSTAGRAM, InstagramShareConnector)
register_connector(IntegrationPlatform.FACEBOOK, FacebookShareConnector)

__all__ = [
    "FacebookShareConnector",
    "InstagramShareConnector",
    "SocialShareConnector",
    "UnsafeTargetError",
    "validate_social_urls",
]
