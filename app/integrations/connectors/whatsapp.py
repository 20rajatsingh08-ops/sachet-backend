"""Official WhatsApp Business Cloud API connector implementing BaseIntegrationConnector."""

from __future__ import annotations

import hashlib
import hmac
from typing import Any

import httpx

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


def verify_whatsapp_signature(
    raw_body: bytes,
    signature_header: str | None,
    app_secret: str,
) -> bool:
    """Verify X-Hub-Signature-256 ('sha256=<hex>') using constant-time HMAC-SHA256."""
    if not app_secret or not signature_header:
        return False
    header = signature_header.strip()
    if not header.lower().startswith("sha256="):
        return False
    provided_hex = header[7:].strip().lower()
    expected_hex = hmac.new(
        app_secret.strip().encode("utf-8"),
        raw_body,
        hashlib.sha256,
    ).hexdigest()
    return hmac.compare_digest(provided_hex, expected_hex)


def verify_whatsapp_challenge(
    *,
    mode: str | None,
    token: str | None,
    challenge: str | None,
    expected_verify_token: str,
) -> str | None:
    """Verify WhatsApp webhook GET subscription challenge."""
    if (
        mode == "subscribe"
        and expected_verify_token
        and token
        and challenge
        and hmac.compare_digest(token.strip(), expected_verify_token.strip())
    ):
        return challenge
    return None


def _extract_whatsapp_message(payload: dict[str, Any]) -> tuple[dict[str, Any] | None, str]:
    entries = payload.get("entry") or []
    if not isinstance(entries, list) or not entries:
        return None, ""
    changes = entries[0].get("changes") or []
    if not isinstance(changes, list) or not changes:
        return None, ""
    value = changes[0].get("value") or {}
    messages = value.get("messages") or []
    if not isinstance(messages, list) or not messages:
        return None, ""
    msg = messages[0]
    if not isinstance(msg, dict):
        return None, ""
    contacts = value.get("contacts") or []
    profile_name = ""
    if isinstance(contacts, list) and contacts:
        profile_name = str(contacts[0].get("profile", {}).get("name", ""))
    return msg, profile_name


class WhatsAppConnector(BaseIntegrationConnector):
    """E2EE-safe WhatsApp forward-to-check intake connector."""

    platform = IntegrationPlatform.WHATSAPP

    def validate_consent(self, payload: dict[str, Any]) -> bool:
        if payload.get("consent_verified") is False:
            return False
        msg, _ = _extract_whatsapp_message(payload)
        return msg is not None

    def normalize_payload(self, raw_payload: dict[str, Any]) -> NormalizedIntakeItem:
        msg, profile_name = _extract_whatsapp_message(raw_payload)
        msg = msg or {}
        text_obj = msg.get("text") or {}
        body = str(text_obj.get("body", "")).strip()
        context = msg.get("context") or {}
        forwarded = bool(context.get("forwarded") or context.get("frequently_forwarded"))
        frequently_forwarded = bool(context.get("frequently_forwarded"))

        return NormalizedIntakeItem(
            platform=self.platform,
            external_message_id=str(msg.get("id", "wa_0")),
            user_id=str(raw_payload["user_id"]) if raw_payload.get("user_id") else None,
            sender_handle=str(msg.get("from", "")),
            sender_display_name=profile_name,
            text_content=body,
            extracted_urls=extract_urls(body),
            metadata={
                "forwarded": forwarded,
                "frequently_forwarded": frequently_forwarded,
                "e2ee_note": "Analyzed only message explicitly forwarded/sent to intake.",
            },
            consent_verified=self.validate_consent(raw_payload),
        )

    async def route_workflow(self, item: NormalizedIntakeItem) -> ConnectorResult:
        return await dispatch_intake_item(item)

    def format_reply(self, result: ConnectorResult) -> str:
        conf = (
            f"{round(result.confidence_percent)}% ({result.confidence_band})"
            if result.confidence_percent is not None
            else "Unverified"
        )
        return (
            f"SACHET (WhatsApp Check)\n"
            f"Risk Level: {result.risk_level.upper()}\n"
            f"Confidence: {conf}\n"
            f"Summary: {result.summary}\n"
            f"Notice: Missing threat-intel match does not mean safe.\n"
            f"Next Step: Do not click links or send payments until verified via an official channel."
        )


async def send_whatsapp_reply(
    *,
    recipient_phone: str,
    text: str,
    phone_number_id: str = "",
    access_token: str = "",
    timeout_seconds: float = 10.0,
) -> dict[str, Any]:
    """Send WhatsApp Cloud API reply with 10s timeout, or dry-run when unconfigured."""
    if not phone_number_id.strip() or not access_token.strip():
        log_connector_event(
            "whatsapp.send_reply.dry_run",
            platform=IntegrationPlatform.WHATSAPP,
            extra={"has_recipient": bool(recipient_phone)},
        )
        return {"ok": True, "dry_run": True}

    url = f"https://graph.facebook.com/v20.0/{phone_number_id.strip()}/messages"
    async with httpx.AsyncClient(timeout=timeout_seconds, follow_redirects=False) as client:
        resp = await client.post(
            url,
            headers={"Authorization": f"Bearer {access_token.strip()}"},
            json={
                "messaging_product": "whatsapp",
                "to": recipient_phone,
                "type": "text",
                "text": {"body": text[:4000]},
            },
        )
        resp.raise_for_status()
        return dict(resp.json())


register_connector(IntegrationPlatform.WHATSAPP, WhatsAppConnector)
