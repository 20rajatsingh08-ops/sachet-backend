"""Official Telegram Bot API connector implementing BaseIntegrationConnector."""

from __future__ import annotations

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

TELEGRAM_START_MESSAGE = (
    "SACHET Privacy Notice:\n"
    "Only messages, links, or forwards you explicitly send to this bot are analyzed.\n"
    "Unrelated group chatter is ignored. Send /help for usage examples."
)

TELEGRAM_HELP_MESSAGE = (
    "How to use SACHET:\n"
    "- Forward a suspicious SMS/email message here\n"
    "- Paste a URL (e.g. https://example.com)\n"
    "- Or send /check <text or URL>"
)


def verify_telegram_webhook_secret(
    header_value: str | None,
    expected_secret: str,
) -> bool:
    """Constant-time verification of X-Telegram-Bot-Api-Secret-Token header."""
    if not expected_secret or not header_value:
        return False
    return hmac.compare_digest(
        header_value.strip().encode("utf-8"),
        expected_secret.strip().encode("utf-8"),
    )


def _extract_message_object(payload: dict[str, Any]) -> dict[str, Any] | None:
    msg = payload.get("message") or payload.get("edited_message")
    return msg if isinstance(msg, dict) else None


def _extract_text(msg: dict[str, Any]) -> str:
    return str(msg.get("text") or msg.get("caption") or "").strip()


def _extract_command(text: str) -> tuple[str, str]:
    stripped = text.strip()
    if not stripped.startswith("/"):
        return "", stripped
    parts = stripped.split(maxsplit=1)
    cmd = parts[0].split("@", 1)[0].lower()
    arg = parts[1].strip() if len(parts) > 1 else ""
    return cmd, arg


class TelegramConnector(BaseIntegrationConnector):
    """Telegram Bot webhook/update adapter with strict private/explicit-command consent."""

    platform = IntegrationPlatform.TELEGRAM

    def __init__(self, *, bot_username: str = "") -> None:
        self.bot_username = bot_username.lstrip("@").lower()

    def validate_consent(self, payload: dict[str, Any]) -> bool:
        msg = _extract_message_object(payload)
        if msg is None:
            return False

        chat = msg.get("chat") or {}
        chat_type = str(chat.get("type", "")).lower()
        if chat_type == "private":
            return True

        text = _extract_text(msg)
        cmd, _ = _extract_command(text)
        if cmd in {"/start", "/help", "/check"}:
            return True
        if self.bot_username and f"@{self.bot_username}" in text.lower():
            return True
        return False

    def handle_command_text(self, raw_payload: dict[str, Any]) -> str | None:
        msg = _extract_message_object(raw_payload)
        if msg is None:
            return None
        cmd, _ = _extract_command(_extract_text(msg))
        if cmd == "/start":
            return TELEGRAM_START_MESSAGE
        if cmd == "/help":
            return TELEGRAM_HELP_MESSAGE
        return None

    def normalize_payload(self, raw_payload: dict[str, Any]) -> NormalizedIntakeItem:
        msg = _extract_message_object(raw_payload) or {}
        sender = msg.get("from") or {}
        chat = msg.get("chat") or {}
        raw_text = _extract_text(msg)
        cmd, arg = _extract_command(raw_text)
        effective_text = arg if cmd == "/check" else raw_text

        first = str(sender.get("first_name", "")).strip()
        last = str(sender.get("last_name", "")).strip()
        display_name = " ".join(p for p in (first, last) if p)

        media_refs: list[str] = []
        if msg.get("photo"):
            media_refs.append("telegram:photo")
        if msg.get("document"):
            media_refs.append("telegram:document")
        if msg.get("video"):
            media_refs.append("telegram:video")
        if msg.get("voice") or msg.get("audio"):
            media_refs.append("telegram:audio")

        return NormalizedIntakeItem(
            platform=self.platform,
            external_message_id=str(msg.get("message_id", raw_payload.get("update_id", "tg_0"))),
            user_id=str(sender["id"]) if sender.get("id") is not None else None,
            sender_handle=str(sender.get("username", "")),
            sender_display_name=display_name,
            text_content=effective_text,
            extracted_urls=extract_urls(effective_text),
            media_refs=media_refs,
            metadata={
                "chat_id": str(chat.get("id", "")),
                "chat_type": str(chat.get("type", "")),
                "forwarded": bool(msg.get("forward_date") or msg.get("forward_origin")),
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
        indicators = [result.summary] + [
            lim for lim in result.limitations[:2] if lim != result.summary
        ]
        indicators_block = "\n".join(f"- {item[:180]}" for item in indicators[:3])
        unknown_note = (
            result.unknowns[0]
            if result.unknowns
            else "Missing threat-intel match does not mean safe."
        )
        return (
            f"SACHET Assessment\n"
            f"Risk Level: {result.risk_level.upper()}\n"
            f"Confidence: {conf}\n\n"
            f"Key Indicators:\n{indicators_block}\n\n"
            f"Unknowns / Limitations:\n- {unknown_note}\n"
            f"- Missing threat-intel match does not mean safe.\n\n"
            f"Next Step: Verify via an official bookmarked site before clicking links or sharing data."
        )


async def send_telegram_reply(
    chat_id: int | str,
    text: str,
    bot_token: str = "",
    *,
    timeout_seconds: float = 10.0,
) -> dict[str, Any]:
    """Send Telegram reply via Bot API with 10s timeout, or dry-run when token is unset."""
    clean_token = bot_token.strip()
    if not clean_token:
        log_connector_event(
            "telegram.send_reply.dry_run",
            platform=IntegrationPlatform.TELEGRAM,
            extra={"chat_id": str(chat_id)},
        )
        return {"ok": True, "dry_run": True, "chat_id": str(chat_id)}

    url = f"https://api.telegram.org/bot{clean_token}/sendMessage"
    async with httpx.AsyncClient(timeout=timeout_seconds, follow_redirects=False) as client:
        resp = await client.post(
            url,
            json={
                "chat_id": chat_id,
                "text": text[:4000],
                "disable_web_page_preview": True,
            },
        )
        resp.raise_for_status()
        return dict(resp.json())


register_connector(IntegrationPlatform.TELEGRAM, TelegramConnector)
