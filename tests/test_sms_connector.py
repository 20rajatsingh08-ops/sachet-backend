"""Unit tests for the SMS Protection connector (Part 3)."""

from __future__ import annotations

import pytest

from app.integrations.connectors.registry import get_connector
from app.integrations.connectors.schemas import IntegrationPlatform
from app.integrations.connectors.sms import (
    SmsConnector,
    analyze_sms_indicators,
    redact_sms_pii,
)


def test_sms_connector_is_registered() -> None:
    connector = get_connector(IntegrationPlatform.SMS)
    assert isinstance(connector, SmsConnector)


def test_fake_delivery_sms_indicators() -> None:
    text = (
        "USPS: Your parcel delivery failed due to incomplete address. "
        "Pay customs fee to reschedule: https://bit.ly/fake-parcel-99"
    )
    report = analyze_sms_indicators(text, sender="+15550192834")

    assert "parcel_delivery_lure" in report.delivery_scam_cues
    assert "reschedule_or_fee_prompt" in report.delivery_scam_cues
    assert "url_shortener_in_sms" in report.delivery_scam_cues
    assert report.extracted_urls == ["https://bit.ly/fake-parcel-99"]
    assert any("evidence only" in item.lower() for item in report.sender_anomalies)
    assert "evidence only" in report.evidence_only_note.lower()


def test_banking_kyc_scam_indicators_and_otp_redaction() -> None:
    text = (
        "URGENT: Your bank account will be blocked within 24 hours! "
        "Update KYC immediately at https://kyc-verify-example.test or call +1 800 555 0199. "
        "Your OTP is 482910."
    )
    report = analyze_sms_indicators(text, sender="AX-BANKTX")
    redacted = redact_sms_pii(text)

    assert "kyc_or_pan_urgency" in report.banking_kyc_cues
    assert "account_suspension_threat" in report.banking_kyc_cues
    assert "banking_or_card_lure" in report.banking_kyc_cues
    assert "+1 800 555 0199" in report.callback_numbers
    assert "482910" not in redacted
    assert "[REDACTED_OTP]" in redacted
    assert "800 555 0199" not in redacted
    assert "[REDACTED_PHONE]" in redacted


@pytest.mark.asyncio
async def test_sms_consent_rejection_blocks_unconsented_intake() -> None:
    connector = SmsConnector()
    payload = {
        "sender_handle": "+15550101010",
        "message_text": "Your package is waiting at https://bit.ly/pkg",
        "source_mode": "share_sheet",
        "consent_verified": False,
    }
    assert connector.validate_consent(payload) is False
    item = connector.normalize_payload(payload)
    with pytest.raises(PermissionError):
        await connector.route_workflow(item)


@pytest.mark.asyncio
async def test_sms_share_sheet_routing_and_no_match_not_safe() -> None:
    connector = SmsConnector()
    payload = {
        "sender_handle": "+15550123456",
        "message_text": (
            "Your OTP is 938412 for netbanking KYC update. "
            "Call +1 415 555 0144 or visit https://example.com/kyc"
        ),
        "received_at": "2026-12-28T09:00:00Z",
        "source_mode": "share_sheet",
        "consent_verified": True,
    }
    assert connector.validate_consent(payload) is True
    item = connector.normalize_payload(payload)
    assert "938412" not in item.text_content
    assert "415 555 0144" not in item.text_content

    result = await connector.route_workflow(item)
    assert result.platform == IntegrationPlatform.SMS
    assert result.workflow_used == "comms_scan"
    assert any("never proves" in u.lower() or "does not mean safe" in u.lower() for u in result.unknowns)
    assert "does not mean safe" in result.reply_text.lower()
