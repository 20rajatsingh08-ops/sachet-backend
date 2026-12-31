"""Unit tests for Gmail & Outlook connectors, OAuth state/PKCE, and .eml fallback."""

from __future__ import annotations

import asyncio
import time

import pytest

from app.integrations.connectors import (
    GMAIL_READONLY_SCOPE,
    OUTLOOK_READONLY_SCOPE,
    GmailConnector,
    OutlookConnector,
    create_signed_oauth_state,
    generate_pkce_pair,
    get_connector,
    verify_signed_oauth_state,
)


def test_oauth_state_pkce_and_tamper_expiry_checks() -> None:
    verifier, challenge = generate_pkce_pair()
    assert len(verifier) >= 32
    assert len(challenge) >= 32
    assert verifier != challenge

    key = "test-oauth-state-signing-key"
    token = create_signed_oauth_state(
        user_id="user-oauth-1",
        provider="gmail",
        signing_key=key,
        ttl_seconds=300,
    )
    claims = verify_signed_oauth_state(token, signing_key=key, expected_provider="gmail")
    assert claims["uid"] == "user-oauth-1"
    assert claims["prv"] == "gmail"

    with pytest.raises(ValueError, match="provider"):
        verify_signed_oauth_state(token, signing_key=key, expected_provider="outlook")

    with pytest.raises(ValueError, match="signature"):
        verify_signed_oauth_state(token + "tamper", signing_key=key)

    with pytest.raises(ValueError, match="expired"):
        verify_signed_oauth_state(token, signing_key=key, now=int(time.time()) + 1000)


def test_gmail_and_outlook_offline_eml_fallback_and_evidence_only() -> None:
    gmail = get_connector("gmail")
    outlook = get_connector("outlook")
    assert isinstance(gmail, GmailConnector)
    assert isinstance(outlook, OutlookConnector)
    assert gmail.required_scope == GMAIL_READONLY_SCOPE
    assert outlook.required_scope == OUTLOOK_READONLY_SCOPE

    raw_eml = (
        'From: "security@paypal.com" <alert@paypa1-support.example>\r\n'
        "Reply-To: wire@external-scam.example\r\n"
        "Subject: Urgent Account Verification\r\n"
        "Authentication-Results: mx.example; spf=pass; dkim=pass; dmarc=pass\r\n"
        "Content-Type: text/plain; charset=utf-8\r\n"
        "\r\n"
        "Verify immediately at https://paypa1-support.example/login\r\n"
    )

    fetched = asyncio.run(
        gmail.fetch_message_metadata(message_id="gm-1", access_token="", raw_eml=raw_eml)
    )
    assert fetched["offline_fallback"] is True

    item = gmail.normalize_payload({**fetched, "user_id": "u-gm-1", "consent_verified": True})
    assert item.metadata["auth_evidence_only"] is True
    assert len(item.metadata["impersonation_hints"]) >= 1

    res = asyncio.run(gmail.route_workflow(item))
    assert res.workflow_used == "comms_scan"
    assert any("never prove" in lim.lower() for lim in res.limitations)

    out_item = outlook.normalize_payload(
        {
            "message_id": "ol-1",
            "subject": "Invoice",
            "from_address": "billing@vendor.example",
            "body": "Pay at https://vendor-pay.example/",
            "offline_fallback": True,
            "consent_verified": True,
        }
    )
    out_res = asyncio.run(outlook.route_workflow(out_item))
    assert out_res.workflow_used == "comms_scan"
    assert any("offline" in u.lower() or "unavailable" in u.lower() for u in out_res.unknowns)
