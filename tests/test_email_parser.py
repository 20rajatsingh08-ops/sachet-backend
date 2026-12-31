"""Unit tests for safe .eml and raw email-header parser."""

from __future__ import annotations

import asyncio

from app.integrations.connectors import (
    IntegrationPlatform,
    dispatch_intake_item,
    email_to_normalized_intake,
    parse_raw_email,
)


def test_spoofed_display_name_reply_to_mismatch_and_auth_evidence_only() -> None:
    raw_eml = (
        'From: "billing@microsoft.com" <attacker@compromised-mail.example>\r\n'
        "Reply-To: urgent-wire@external-drop.example\r\n"
        "Return-Path: <bounce@compromised-mail.example>\r\n"
        "Subject: URGENT Wire Update\r\n"
        "Message-ID: <msg-991@compromised-mail.example>\r\n"
        "Date: Mon, 28 Dec 2026 10:00:00 +0000\r\n"
        "Authentication-Results: mx.google.com; dkim=pass; spf=pass; dmarc=pass\r\n"
        "Content-Type: text/plain; charset=utf-8\r\n"
        "\r\n"
        "Please pay immediately at https://micros0ft-pay.example/invoice\r\n"
    )

    parsed = parse_raw_email(raw_eml)
    assert parsed.from_address == "attacker@compromised-mail.example"
    assert parsed.reply_to_domain == "external-drop.example"
    assert parsed.evidence_signals.spf == "pass"
    assert parsed.evidence_signals.dkim == "pass"
    assert parsed.evidence_signals.dmarc == "pass"
    assert parsed.evidence_signals.treated_as_evidence_only is True
    assert "never prove" in parsed.evidence_signals.note.lower()
    assert len(parsed.impersonation_hints) == 2
    assert parsed.extracted_urls == ["https://micros0ft-pay.example/invoice"]

    item = email_to_normalized_intake(raw_eml, platform="outlook", user_id="u-eml-1")
    assert item.platform == IntegrationPlatform.OUTLOOK
    assert item.metadata["auth_evidence_only"] is True
    res = asyncio.run(dispatch_intake_item(item))
    assert res.workflow_used == "comms_scan"


def test_oversized_body_is_truncated_with_unknown_disclosure() -> None:
    huge_body = "A" * 60_000
    raw_eml = (
        "From: sender@example.org\r\n"
        "Subject: Large Notice\r\n"
        "Content-Type: text/plain; charset=utf-8\r\n"
        "\r\n"
        f"{huge_body}\r\n"
    )
    parsed = parse_raw_email(raw_eml)
    assert parsed.truncated is True
    assert len(parsed.body_text) <= 50_000
    assert any("truncated" in u.lower() for u in parsed.unknowns)
