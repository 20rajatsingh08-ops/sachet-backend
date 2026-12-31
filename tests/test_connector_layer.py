"""Unit tests for shared Integration Adapter Layer (connectors/)."""

from __future__ import annotations

import asyncio
import logging

import pytest

from app.integrations.connectors import (
    BaseIntegrationConnector,
    ConnectorResult,
    IntegrationPlatform,
    NormalizedIntakeItem,
    dispatch_intake_item,
    extract_urls,
    get_connector,
    log_connector_event,
    register_connector,
    select_workflow_for_item,
)


class _DummyTelegramConnector(BaseIntegrationConnector):
    platform = IntegrationPlatform.TELEGRAM

    def validate_consent(self, payload: dict) -> bool:
        return bool(payload.get("consent_verified", False))

    def normalize_payload(self, raw_payload: dict) -> NormalizedIntakeItem:
        text = str(raw_payload.get("text", ""))
        return NormalizedIntakeItem(
            platform=self.platform,
            external_message_id=str(raw_payload.get("message_id", "tg_1")),
            sender_handle=str(raw_payload.get("username", "@sender")),
            text_content=text,
            extracted_urls=extract_urls(text),
            consent_verified=self.validate_consent(raw_payload),
        )

    async def route_workflow(self, item: NormalizedIntakeItem) -> ConnectorResult:
        return await dispatch_intake_item(item)

    def format_reply(self, result: ConnectorResult) -> str:
        return result.reply_text


def test_extract_urls_deduplicates_and_strips_punctuation() -> None:
    text = (
        "Check https://example.com/login?a=1, and https://example.com/login?a=1! "
        "Also http://sub.example.org/docs)."
    )
    urls = extract_urls(text)
    assert urls == [
        "https://example.com/login?a=1",
        "http://sub.example.org/docs",
    ]


def test_registry_and_normalization() -> None:
    register_connector(IntegrationPlatform.TELEGRAM, _DummyTelegramConnector)
    connector = get_connector("telegram")
    item = connector.normalize_payload(
        {
            "message_id": "42",
            "username": "@alice_tg",
            "text": "Urgent invoice at https://billing.example/pay.",
            "consent_verified": True,
        }
    )
    assert item.platform == IntegrationPlatform.TELEGRAM
    assert item.extracted_urls == ["https://billing.example/pay"]
    assert item.consent_verified is True


def test_routing_and_consent_and_guardrails() -> None:
    comms_item = NormalizedIntakeItem(
        platform=IntegrationPlatform.SMS,
        external_message_id="sms-1",
        sender_handle="+15551234567",
        text_content="URGENT: verify bank at https://bank-verify.example/pay",
        consent_verified=True,
    )
    wf_comms, mod_comms = select_workflow_for_item(comms_item)
    assert wf_comms == "comms_scan" and mod_comms == "sms"

    yt_item = NormalizedIntakeItem(
        platform=IntegrationPlatform.YOUTUBE,
        external_message_id="yt-1",
        extracted_urls=["https://www.youtube.com/watch?v=dQw4w9WgXcQ"],
        consent_verified=True,
    )
    wf_yt, mod_yt = select_workflow_for_item(yt_item)
    assert wf_yt == "website_scan" and mod_yt == "url"

    media_item = NormalizedIntakeItem(
        platform=IntegrationPlatform.INSTAGRAM,
        external_message_id="ig-1",
        media_refs=["s3://ephemeral/clip.mp4"],
        consent_verified=True,
    )
    wf_media, mod_media = select_workflow_for_item(media_item)
    assert wf_media == "media_scan" and mod_media == "media"

    # Unconsented item must be rejected.
    unconsented = comms_item.model_copy(update={"consent_verified": False})
    with pytest.raises(PermissionError):
        asyncio.run(dispatch_intake_item(unconsented))

    # Dispatched result preserves workflow, separate risk/confidence, and guardrails.
    res = asyncio.run(dispatch_intake_item(yt_item))
    assert res.workflow_used == "website_scan"
    assert res.risk_level in {"critical", "high", "medium", "low", "unknown"}
    assert any("never proves safety" in lim.lower() for lim in res.limitations)


def test_pii_safe_logging_scrubs_secrets_and_emails(caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level(logging.INFO)
    log_connector_event(
        "connector.test sk-live-secret1234567890abcdef alice@example.com",
        platform=IntegrationPlatform.TELEGRAM,
        extra={
            "bot_token": "123456:ABC-DEF1234ghIkl-zyx57W2v1u123ew11",
            "user_email": "alice@example.com",
        },
    )
    combined = " ".join(
        [rec.getMessage() + " " + str(getattr(rec, "extra_fields", {})) for rec in caplog.records]
    )
    assert "sk-live-secret1234567890abcdef" not in combined
    assert "alice@example.com" not in combined
    assert "ABC-DEF1234ghIkl" not in combined
