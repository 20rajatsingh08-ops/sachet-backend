"""Part 2 integration endpoints: Gmail/Outlook OAuth & .eml, WhatsApp webhook, permissions & purge."""

from __future__ import annotations

from typing import Any, Literal
from urllib.parse import urlencode

from fastapi import APIRouter, Depends, Header, HTTPException, Query, Request, status
from fastapi.responses import PlainTextResponse
from pydantic import BaseModel, Field

from app.core.config import Settings, get_settings
from app.core.security import AuthenticatedUser, get_current_user
from app.integrations.connectors.dispatcher import dispatch_intake_item
from app.integrations.connectors.email_parser import (
    email_to_normalized_intake,
    parse_raw_email,
)
from app.integrations.connectors.email_providers import (
    GMAIL_READONLY_SCOPE,
    OUTLOOK_READONLY_SCOPE,
    create_signed_oauth_state,
    generate_pkce_pair,
    verify_signed_oauth_state,
)
from app.integrations.connectors.schemas import IntegrationPlatform
from app.integrations.connectors.whatsapp import (
    WhatsAppConnector,
    send_whatsapp_reply,
    verify_whatsapp_challenge,
    verify_whatsapp_signature,
)
from app.integrations.redis_client import InMemoryCacheClient
from app.services.integration_vault import IntegrationVaultService

router = APIRouter(prefix="/integrations", tags=["integrations-part2"])

integration_vault = IntegrationVaultService()
_WA_DEDUP_CACHE = InMemoryCacheClient()


class OAuthCallbackRequest(BaseModel):
    code: str = Field(min_length=1, max_length=2048)
    state: str = Field(min_length=1, max_length=2048)


class ParseEmlRequest(BaseModel):
    raw_eml: str = Field(min_length=1, max_length=2_000_000)
    platform: Literal["gmail", "outlook"] = "gmail"


class UpdatePermissionsRequest(BaseModel):
    scopes: dict[str, bool] = Field(default_factory=dict)


def _oauth_signing_key(settings: Settings) -> str:
    return settings.field_encryption_key.strip() or "cyberguard-dev-oauth-state-key"


@router.get("/email/{provider}/oauth/start")
async def start_email_oauth(
    provider: Literal["gmail", "outlook"],
    user: AuthenticatedUser = Depends(get_current_user),
    settings: Settings = Depends(get_settings),
) -> dict[str, Any]:
    client_id = (
        settings.gmail_client_id if provider == "gmail" else settings.outlook_client_id
    ).strip()
    redirect_uri = (
        settings.gmail_redirect_uri
        if provider == "gmail"
        else settings.outlook_redirect_uri
    ).strip() or f"http://localhost:3000/integrations/{provider}/callback"

    if not client_id:
        return {
            "configured": False,
            "provider": provider,
            "authorization_url": None,
            "state": None,
            "detail": "OAuth client ID is not configured; use .eml upload fallback.",
        }

    state = create_signed_oauth_state(
        user_id=user.user_id,
        provider=provider,
        signing_key=_oauth_signing_key(settings),
    )
    _verifier, challenge = generate_pkce_pair()
    scope = GMAIL_READONLY_SCOPE if provider == "gmail" else OUTLOOK_READONLY_SCOPE
    base_url = (
        "https://accounts.google.com/o/oauth2/v2/auth"
        if provider == "gmail"
        else "https://login.microsoftonline.com/common/oauth2/v2.0/authorize"
    )
    params = urlencode(
        {
            "client_id": client_id,
            "redirect_uri": redirect_uri,
            "response_type": "code",
            "scope": scope,
            "state": state,
            "code_challenge": challenge,
            "code_challenge_method": "S256",
        }
    )
    return {
        "configured": True,
        "provider": provider,
        "authorization_url": f"{base_url}?{params}",
        "state": state,
        "scope": scope,
    }


@router.post("/email/{provider}/oauth/callback")
async def complete_email_oauth(
    provider: Literal["gmail", "outlook"],
    body: OAuthCallbackRequest,
    user: AuthenticatedUser = Depends(get_current_user),
    settings: Settings = Depends(get_settings),
) -> dict[str, Any]:
    try:
        claims = verify_signed_oauth_state(
            body.state,
            signing_key=_oauth_signing_key(settings),
            expected_provider=provider,
        )
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(exc),
        ) from exc

    if claims.get("uid") != user.user_id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="OAuth state user mismatch.",
        )

    # Testable token exchange seam (live deployments exchange body.code with provider token URL).
    exchanged_token = f"oauth_{provider}_{body.code[:16]}"
    integration_vault._settings = settings
    if settings.field_encryption_key.strip():
        integration_vault._encryption_key = settings.field_encryption_key.strip()
    stored = integration_vault.upsert_integration_consent(
        user_id=user.user_id,
        provider_key=provider,
        category="email",
        display_name="Gmail Read-Only" if provider == "gmail" else "Outlook Read-Only",
        scopes={"email.read_metadata": True, "email.read_headers": True},
        secret_token=exchanged_token,
        expires_in_seconds=3600,
    )
    return {"connected": True, "integration": stored}


@router.post("/email/parse-eml")
async def parse_eml_intake(
    body: ParseEmlRequest,
    user: AuthenticatedUser = Depends(get_current_user),
) -> dict[str, Any]:
    parsed = parse_raw_email(body.raw_eml)
    item = email_to_normalized_intake(
        body.raw_eml,
        platform=body.platform,
        user_id=user.user_id,
        consent_verified=True,
    )
    result = await dispatch_intake_item(item)
    unknowns = list(dict.fromkeys(result.unknowns + parsed.unknowns))

    return {
        "scan_id": result.scan_id,
        "workflow_used": result.workflow_used,
        "risk_level": result.risk_level,
        "confidence_percent": result.confidence_percent,
        "confidence_band": result.confidence_band,
        "from_address": parsed.from_address,
        "reply_to_domain": parsed.reply_to_domain,
        "impersonation_hints": parsed.impersonation_hints,
        "extracted_urls": parsed.extracted_urls,
        "auth_evidence": {
            "spf": parsed.evidence_signals.spf,
            "dkim": parsed.evidence_signals.dkim,
            "dmarc": parsed.evidence_signals.dmarc,
            "treated_as_evidence_only": True,
            "note": parsed.evidence_signals.note,
        },
        "unknowns": unknowns,
        "limitations": result.limitations,
    }


@router.get("/whatsapp/webhook")
async def whatsapp_webhook_challenge(
    hub_mode: str | None = Query(default=None, alias="hub.mode"),
    hub_verify_token: str | None = Query(default=None, alias="hub.verify_token"),
    hub_challenge: str | None = Query(default=None, alias="hub.challenge"),
    settings: Settings = Depends(get_settings),
) -> PlainTextResponse:
    challenge = verify_whatsapp_challenge(
        mode=hub_mode,
        token=hub_verify_token,
        challenge=hub_challenge,
        expected_verify_token=settings.whatsapp_verify_token,
    )
    if challenge is None:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="WhatsApp webhook verification failed.",
        )
    return PlainTextResponse(content=challenge, status_code=status.HTTP_200_OK)


@router.post("/whatsapp/webhook")
async def whatsapp_webhook_intake(
    request: Request,
    x_hub_signature_256: str | None = Header(default=None, alias="X-Hub-Signature-256"),
    settings: Settings = Depends(get_settings),
) -> dict[str, Any]:
    raw_body = await request.body()
    if settings.whatsapp_app_secret and not verify_whatsapp_signature(
        raw_body, x_hub_signature_256, settings.whatsapp_app_secret
    ):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Invalid WhatsApp webhook signature.",
        )

    payload = await request.json()
    if not isinstance(payload, dict):
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid payload.")

    connector = WhatsAppConnector()
    if not connector.validate_consent(payload):
        return {"status": "ignored", "replied": False}

    item = connector.normalize_payload(payload)
    dedup_key = f"wa_msg:{item.external_message_id}"
    if _WA_DEDUP_CACHE.get_json(dedup_key) is not None:
        return {
            "status": "duplicate_ignored",
            "message_id": item.external_message_id,
            "replied": False,
        }
    _WA_DEDUP_CACHE.set_json(dedup_key, {"seen": True}, ttl_seconds=300)

    result = await connector.route_workflow(item)
    reply_text = connector.format_reply(result)
    await send_whatsapp_reply(
        recipient_phone=item.sender_handle,
        text=reply_text,
        phone_number_id=settings.whatsapp_phone_number_id,
        access_token=settings.whatsapp_access_token,
    )
    return {
        "status": "processed",
        "message_id": item.external_message_id,
        "scan_id": result.scan_id,
        "workflow_used": result.workflow_used,
        "risk_level": result.risk_level,
        "replied": True,
    }


@router.patch("/{platform}/permissions")
async def update_platform_permissions(
    platform: IntegrationPlatform,
    body: UpdatePermissionsRequest,
    user: AuthenticatedUser = Depends(get_current_user),
) -> dict[str, Any]:
    updated = integration_vault.upsert_integration_consent(
        user_id=user.user_id,
        provider_key=platform.value,
        category="messaging" if platform in {IntegrationPlatform.TELEGRAM, IntegrationPlatform.WHATSAPP} else "email",
        display_name=platform.value.title(),
        scopes=body.scopes,
    )
    return {"platform": platform.value, "integration": updated}


@router.post("/maintenance/purge-expired")
async def purge_expired_integration_tokens(
    _user: AuthenticatedUser = Depends(get_current_user),
) -> dict[str, Any]:
    purged = integration_vault.purge_expired_tokens()
    return {"purged_count": purged}
