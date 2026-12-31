"""External integration connector webhook & status endpoints (Telegram, etc.)."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, Header, HTTPException, Request, status
from pydantic import BaseModel, Field

from app.core.config import Settings, get_settings
from app.core.rate_limit import RateLimiter
from app.core.security import AuthenticatedUser, get_current_user
from app.integrations.connectors.base import log_connector_event
from app.integrations.connectors.schemas import IntegrationPlatform
from app.integrations.connectors.telegram import (
    TelegramConnector,
    send_telegram_reply,
    verify_telegram_webhook_secret,
)
from app.integrations.connectors.youtube import (
    YouTubeConnector,
    analyze_youtube_indicators,
    extract_youtube_video_id,
    fetch_youtube_metadata,
)
from app.integrations.redis_client import InMemoryCacheClient, get_cache_client

router = APIRouter(prefix="/integrations", tags=["integrations-connectors"])

MAX_WEBHOOK_PAYLOAD_BYTES = 256 * 1024  # 256 KB
_UPDATE_DEDUP_TTL_SECONDS = 300
_LOCAL_FALLBACK_CACHE = InMemoryCacheClient()


def _resolve_cache(settings: Settings) -> Any:
    if settings.app_env == "test":
        return _LOCAL_FALLBACK_CACHE
    return get_cache_client()


@router.post("/telegram/webhook")
async def telegram_webhook(
    request: Request,
    x_telegram_bot_api_secret_token: str | None = Header(
        default=None, alias="X-Telegram-Bot-Api-Secret-Token"
    ),
    settings: Settings = Depends(get_settings),
) -> dict[str, Any]:
    raw_body = await request.body()
    if len(raw_body) > MAX_WEBHOOK_PAYLOAD_BYTES:
        raise HTTPException(
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            detail="Telegram webhook payload exceeds maximum allowed size.",
        )

    if settings.telegram_webhook_secret and not verify_telegram_webhook_secret(
        x_telegram_bot_api_secret_token, settings.telegram_webhook_secret
    ):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Invalid Telegram webhook secret token.",
        )

    try:
        payload = await request.json()
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid JSON payload.",
        ) from exc

    if not isinstance(payload, dict):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Webhook payload must be a JSON object.",
        )

    update_id = payload.get("update_id")
    cache = _resolve_cache(settings)
    if update_id is not None:
        dedup_key = f"tg_update:{update_id}"
        if cache.get_json(dedup_key) is not None or _LOCAL_FALLBACK_CACHE.get_json(dedup_key) is not None:
            return {
                "status": "duplicate_ignored",
                "update_id": update_id,
                "scan_id": None,
                "risk_level": None,
                "replied": False,
            }
        cache.set_json(dedup_key, {"seen": True}, ttl_seconds=_UPDATE_DEDUP_TTL_SECONDS)
        _LOCAL_FALLBACK_CACHE.set_json(dedup_key, {"seen": True}, ttl_seconds=_UPDATE_DEDUP_TTL_SECONDS)

    msg = payload.get("message") or payload.get("edited_message") or {}
    chat = msg.get("chat") or {}
    chat_id = chat.get("id")

    if chat_id is not None:
        limiter = RateLimiter(cache)
        rl = limiter.check(
            scope="telegram_chat",
            principal=str(chat_id),
            limit=20,
            window_seconds=60,
        )
        if not rl.allowed:
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Rate limit exceeded for this Telegram chat.",
                headers={"Retry-After": str(rl.retry_after)},
            )

    connector = TelegramConnector(bot_username=settings.telegram_bot_username)

    cmd_reply = connector.handle_command_text(payload)
    if cmd_reply is not None:
        if chat_id is not None:
            await send_telegram_reply(chat_id, cmd_reply, settings.telegram_bot_token)
        return {
            "status": "command_replied",
            "update_id": update_id,
            "scan_id": None,
            "risk_level": None,
            "replied": chat_id is not None,
        }

    if not connector.validate_consent(payload):
        return {
            "status": "ignored_no_consent",
            "update_id": update_id,
            "scan_id": None,
            "risk_level": None,
            "replied": False,
        }

    item = connector.normalize_payload(payload)
    result = await connector.route_workflow(item)
    reply_text = connector.format_reply(result)

    replied = False
    if chat_id is not None:
        await send_telegram_reply(chat_id, reply_text, settings.telegram_bot_token)
        replied = True

    log_connector_event(
        "telegram.webhook.processed",
        platform=IntegrationPlatform.TELEGRAM,
        extra={
            "update_id": update_id,
            "scan_id": result.scan_id,
            "workflow_used": result.workflow_used,
            "risk_level": result.risk_level,
        },
    )

    return {
        "status": "processed",
        "update_id": update_id,
        "scan_id": result.scan_id,
        "workflow_used": result.workflow_used,
        "risk_level": result.risk_level,
        "replied": replied,
    }


@router.get("/telegram/status")
async def telegram_status(
    _user: AuthenticatedUser = Depends(get_current_user),
    settings: Settings = Depends(get_settings),
) -> dict[str, Any]:
    return {
        "configured": bool(settings.telegram_bot_token),
        "bot_username": settings.telegram_bot_username,
        "webhook_secret_set": bool(settings.telegram_webhook_secret),
        "privacy_mode": "user_submitted_only",
    }


class YouTubeAnalyzeRequest(BaseModel):
    url: str = Field(min_length=1, max_length=2048)
    include_description_scan: bool = True
    manual_description: str = Field(default="", max_length=20_000)


_DISCONNECTED_USER_PLATFORMS: dict[tuple[str, str], bool] = {}


@router.post("/youtube/analyze")
async def analyze_youtube(
    body: YouTubeAnalyzeRequest,
    user: AuthenticatedUser = Depends(get_current_user),
    settings: Settings = Depends(get_settings),
) -> dict[str, Any]:
    video_id = extract_youtube_video_id(body.url)
    if video_id is None:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid or spoofed YouTube URL.",
        )

    meta = await fetch_youtube_metadata(video_id, settings.youtube_api_key)
    effective_desc = (
        meta.description
        if meta.live_fetched
        else (body.manual_description if body.include_description_scan else "")
    )
    metadata_source = (
        "youtube_data_api"
        if meta.live_fetched
        else ("manual_input" if effective_desc.strip() else "url_only")
    )

    indicators = analyze_youtube_indicators(meta.title, effective_desc)
    connector = YouTubeConnector(api_key=settings.youtube_api_key)
    item = connector.normalize_payload(
        {
            "url": body.url,
            "title": meta.title,
            "description": effective_desc,
            "channel_title": meta.channel_title,
            "user_id": user.user_id,
            "consent_verified": True,
        }
    )
    result = await connector.route_workflow(item)

    return {
        "video_id": video_id,
        "metadata_source": metadata_source,
        "risk_level": result.risk_level,
        "confidence_percent": result.confidence_percent,
        "confidence_band": result.confidence_band,
        "external_urls": indicators.external_urls,
        "scam_indicators": indicators.scam_cues,
        "unknowns": result.unknowns,
        "limitations": result.limitations,
        "scan_id": result.scan_id,
    }


@router.get("/connectors/status")
async def get_connectors_status(
    user: AuthenticatedUser = Depends(get_current_user),
    settings: Settings = Depends(get_settings),
) -> list[dict[str, Any]]:
    tg_disconnected = _DISCONNECTED_USER_PLATFORMS.get((user.user_id, "telegram"), False)
    yt_disconnected = _DISCONNECTED_USER_PLATFORMS.get((user.user_id, "youtube"), False)
    gm_disconnected = _DISCONNECTED_USER_PLATFORMS.get((user.user_id, "gmail"), False)
    ol_disconnected = _DISCONNECTED_USER_PLATFORMS.get((user.user_id, "outlook"), False)
    wa_disconnected = _DISCONNECTED_USER_PLATFORMS.get((user.user_id, "whatsapp"), False)
    sms_disconnected = _DISCONNECTED_USER_PLATFORMS.get((user.user_id, "sms"), False)
    ig_disconnected = _DISCONNECTED_USER_PLATFORMS.get((user.user_id, "instagram"), False)
    fb_disconnected = _DISCONNECTED_USER_PLATFORMS.get((user.user_id, "facebook"), False)
    return [
        {
            "platform": "telegram",
            "configured": bool(settings.telegram_bot_token),
            "enabled": not tg_disconnected,
            "consent_required": True,
            "privacy_scope": "user_submitted_and_explicit_commands_only",
            "setup_docs_key": "connectors.telegram",
        },
        {
            "platform": "youtube",
            "configured": bool(settings.youtube_api_key),
            "enabled": not yt_disconnected,
            "consent_required": True,
            "privacy_scope": "submitted_video_urls_and_public_snippets_only",
            "setup_docs_key": "connectors.youtube",
        },
        {
            "platform": "gmail",
            "configured": bool(settings.gmail_client_id),
            "enabled": not gm_disconnected,
            "consent_required": True,
            "privacy_scope": "email.read_metadata,email.read_headers",
            "setup_docs_key": "connectors.gmail",
        },
        {
            "platform": "outlook",
            "configured": bool(settings.outlook_client_id),
            "enabled": not ol_disconnected,
            "consent_required": True,
            "privacy_scope": "email.read_metadata,email.read_headers",
            "setup_docs_key": "connectors.outlook",
        },
        {
            "platform": "whatsapp",
            "configured": bool(settings.whatsapp_verify_token and settings.whatsapp_app_secret),
            "enabled": not wa_disconnected,
            "consent_required": True,
            "privacy_scope": "whatsapp.forward_intake",
            "setup_docs_key": "connectors.whatsapp",
        },
        {
            "platform": "sms",
            "configured": True,
            "enabled": not sms_disconnected,
            "consent_required": True,
            "privacy_scope": "sms.explicit_share_sheet_and_paste_only",
            "setup_docs_key": "connectors.sms",
        },
        {
            "platform": "instagram",
            "configured": True,
            "enabled": not ig_disconnected,
            "consent_required": True,
            "privacy_scope": "social.share_to_check_only",
            "setup_docs_key": "connectors.social_share",
        },
        {
            "platform": "facebook",
            "configured": True,
            "enabled": not fb_disconnected,
            "consent_required": True,
            "privacy_scope": "social.share_to_check_only",
            "setup_docs_key": "connectors.social_share",
        },
    ]


@router.post("/{platform}/disconnect")
async def disconnect_connector(
    platform: IntegrationPlatform,
    user: AuthenticatedUser = Depends(get_current_user),
) -> dict[str, Any]:
    _DISCONNECTED_USER_PLATFORMS[(user.user_id, platform.value)] = True
    log_connector_event(
        "connector.consent_revoked",
        platform=platform,
        extra={
            "user_id": user.user_id,
            "action": "disconnect",
            "audit_table": "audit_logs",
        },
    )
    return {
        "platform": platform.value,
        "disconnected": True,
        "consent_revoked": True,
    }
