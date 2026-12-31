"""Gmail and Outlook read-only OAuth connectors and signed PKCE/state helpers."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import time
from typing import Any

import httpx

from app.integrations.connectors.base import (
    BaseIntegrationConnector,
    extract_urls,
    log_connector_event,
)
from app.integrations.connectors.dispatcher import dispatch_intake_item
from app.integrations.connectors.email_parser import (
    AUTH_EVIDENCE_ONLY_NOTE,
    email_to_normalized_intake,
)
from app.integrations.connectors.registry import register_connector
from app.integrations.connectors.schemas import (
    ConnectorResult,
    IntegrationPlatform,
    NormalizedIntakeItem,
)

GMAIL_READONLY_SCOPE = "https://www.googleapis.com/auth/gmail.readonly"
OUTLOOK_READONLY_SCOPE = "Mail.Read"


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _b64url_decode(data: str) -> bytes:
    pad = "=" * (-len(data) % 4)
    return base64.urlsafe_b64decode(data + pad)


def generate_pkce_pair() -> tuple[str, str]:
    """Generate (code_verifier, S256 code_challenge) for OAuth2 PKCE."""
    verifier = _b64url_encode(secrets.token_bytes(32))
    challenge = _b64url_encode(hashlib.sha256(verifier.encode("ascii")).digest())
    return verifier, challenge


def create_signed_oauth_state(
    *,
    user_id: str,
    provider: str,
    signing_key: str,
    ttl_seconds: int = 600,
) -> str:
    """Create HMAC-SHA256 signed, short-lived OAuth state token for CSRF protection."""
    if not signing_key:
        raise ValueError("OAuth state signing_key is required.")
    payload = {
        "uid": user_id,
        "prv": provider.lower().strip(),
        "exp": int(time.time()) + max(30, ttl_seconds),
        "nonce": secrets.token_hex(8),
    }
    body = _b64url_encode(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
    sig = _b64url_encode(
        hmac.new(signing_key.encode("utf-8"), body.encode("ascii"), hashlib.sha256).digest()
    )
    return f"{body}.{sig}"


def verify_signed_oauth_state(
    state_token: str,
    *,
    signing_key: str,
    expected_provider: str | None = None,
    now: int | None = None,
) -> dict[str, Any]:
    """Verify HMAC-SHA256 OAuth state token signature, expiry, and optional provider."""
    if not signing_key or "." not in state_token:
        raise ValueError("Invalid OAuth state token.")
    body, sig = state_token.rsplit(".", 1)
    expected_sig = _b64url_encode(
        hmac.new(signing_key.encode("utf-8"), body.encode("ascii"), hashlib.sha256).digest()
    )
    if not hmac.compare_digest(sig, expected_sig):
        raise ValueError("OAuth state signature mismatch.")

    payload = json.loads(_b64url_decode(body).decode("utf-8"))
    current_ts = now if now is not None else int(time.time())
    if int(payload.get("exp", 0)) < current_ts:
        raise ValueError("OAuth state token expired.")
    if expected_provider and payload.get("prv") != expected_provider.lower().strip():
        raise ValueError("OAuth state provider mismatch.")
    return dict(payload)


class _BaseEmailProviderConnector(BaseIntegrationConnector):
    provider_slug: str

    def validate_consent(self, payload: dict[str, Any]) -> bool:
        return bool(payload.get("consent_verified", False))

    def normalize_payload(self, raw_payload: dict[str, Any]) -> NormalizedIntakeItem:
        raw_eml = raw_payload.get("raw_eml")
        consent = self.validate_consent(raw_payload)
        if raw_eml:
            return email_to_normalized_intake(
                raw_eml,
                platform="outlook" if self.platform == IntegrationPlatform.OUTLOOK else "gmail",
                user_id=raw_payload.get("user_id"),
                consent_verified=consent,
            )

        subject = str(raw_payload.get("subject", ""))
        body = str(raw_payload.get("body", raw_payload.get("text", "")))
        sender = str(raw_payload.get("from_address", raw_payload.get("sender", "")))
        text = "\n".join(p for p in (f"Subject: {subject}" if subject else "", body) if p)
        return NormalizedIntakeItem(
            platform=self.platform,
            external_message_id=str(raw_payload.get("message_id", f"{self.provider_slug}_0")),
            user_id=str(raw_payload["user_id"]) if raw_payload.get("user_id") else None,
            sender_handle=sender,
            sender_display_name=str(raw_payload.get("from_display_name", "")),
            text_content=text,
            extracted_urls=extract_urls(text),
            metadata={
                "auth_evidence_only": True,
                "spf": str(raw_payload.get("spf", "unknown")),
                "dkim": str(raw_payload.get("dkim", "unknown")),
                "dmarc": str(raw_payload.get("dmarc", "unknown")),
                "offline_fallback": bool(raw_payload.get("offline_fallback", False)),
            },
            consent_verified=consent,
        )

    async def route_workflow(self, item: NormalizedIntakeItem) -> ConnectorResult:
        result = await dispatch_intake_item(item)
        unknowns = list(result.unknowns)
        if item.metadata.get("offline_fallback"):
            note = "Live OAuth mailbox fetch unavailable; analyzed submitted headers/text only."
            if note not in unknowns:
                unknowns.append(note)
        limitations = list(result.limitations)
        if AUTH_EVIDENCE_ONLY_NOTE not in limitations:
            limitations.append(AUTH_EVIDENCE_ONLY_NOTE)
        return result.model_copy(update={"unknowns": unknowns, "limitations": limitations})

    def format_reply(self, result: ConnectorResult) -> str:
        return result.reply_text


class GmailConnector(_BaseEmailProviderConnector):
    platform = IntegrationPlatform.GMAIL
    provider_slug = "gmail"
    required_scope = GMAIL_READONLY_SCOPE

    async def fetch_message_metadata(
        self,
        *,
        message_id: str,
        access_token: str = "",
        raw_eml: str = "",
        timeout_seconds: float = 6.0,
    ) -> dict[str, Any]:
        if not access_token.strip():
            return {"raw_eml": raw_eml, "message_id": message_id, "offline_fallback": True}

        url = f"https://gmail.googleapis.com/gmail/v1/users/me/messages/{message_id}"
        try:
            async with httpx.AsyncClient(timeout=timeout_seconds, follow_redirects=False) as client:
                resp = await client.get(
                    url,
                    params={"format": "metadata"},
                    headers={"Authorization": f"Bearer {access_token.strip()}"},
                )
                resp.raise_for_status()
                data = resp.json()
            headers = {
                h["name"].lower(): h["value"]
                for h in (data.get("payload", {}).get("headers") or [])
                if "name" in h and "value" in h
            }
            return {
                "message_id": message_id,
                "subject": headers.get("subject", ""),
                "from_address": headers.get("from", ""),
                "body": str(data.get("snippet", "")),
                "offline_fallback": False,
            }
        except Exception as exc:
            log_connector_event(
                "gmail.fetch_fallback",
                platform=self.platform,
                extra={"message_id": message_id, "error_type": type(exc).__name__},
            )
            return {"raw_eml": raw_eml, "message_id": message_id, "offline_fallback": True}


class OutlookConnector(_BaseEmailProviderConnector):
    platform = IntegrationPlatform.OUTLOOK
    provider_slug = "outlook"
    required_scope = OUTLOOK_READONLY_SCOPE

    async def fetch_message_metadata(
        self,
        *,
        message_id: str,
        access_token: str = "",
        raw_eml: str = "",
        timeout_seconds: float = 6.0,
    ) -> dict[str, Any]:
        if not access_token.strip():
            return {"raw_eml": raw_eml, "message_id": message_id, "offline_fallback": True}

        url = f"https://graph.microsoft.com/v1.0/me/messages/{message_id}"
        try:
            async with httpx.AsyncClient(timeout=timeout_seconds, follow_redirects=False) as client:
                resp = await client.get(
                    url,
                    params={"$select": "subject,from,replyTo,bodyPreview"},
                    headers={"Authorization": f"Bearer {access_token.strip()}"},
                )
                resp.raise_for_status()
                data = resp.json()
            from_addr = (
                data.get("from", {}).get("emailAddress", {}).get("address", "")
            )
            return {
                "message_id": message_id,
                "subject": str(data.get("subject", "")),
                "from_address": str(from_addr),
                "body": str(data.get("bodyPreview", "")),
                "offline_fallback": False,
            }
        except Exception as exc:
            log_connector_event(
                "outlook.fetch_fallback",
                platform=self.platform,
                extra={"message_id": message_id, "error_type": type(exc).__name__},
            )
            return {"raw_eml": raw_eml, "message_id": message_id, "offline_fallback": True}


register_connector(IntegrationPlatform.GMAIL, GmailConnector)
register_connector(IntegrationPlatform.OUTLOOK, OutlookConnector)
