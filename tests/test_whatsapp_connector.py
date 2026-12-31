"""Unit tests for WhatsApp Share / Forward-to-Check connector."""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import json

from app.integrations.connectors import get_connector
from app.integrations.connectors.whatsapp import (
    WhatsAppConnector,
    send_whatsapp_reply,
    verify_whatsapp_challenge,
    verify_whatsapp_signature,
)


def test_whatsapp_challenge_and_hmac_signature() -> None:
    assert (
        verify_whatsapp_challenge(
            mode="subscribe",
            token="verify-tok-1",
            challenge="chal-999",
            expected_verify_token="verify-tok-1",
        )
        == "chal-999"
    )
    assert (
        verify_whatsapp_challenge(
            mode="subscribe",
            token="wrong",
            challenge="chal-999",
            expected_verify_token="verify-tok-1",
        )
        is None
    )

    body = json.dumps({"object": "whatsapp_business_account"}).encode("utf-8")
    secret = "wa-app-secret-abc"
    sig = "sha256=" + hmac.new(secret.encode("utf-8"), body, hashlib.sha256).hexdigest()

    assert verify_whatsapp_signature(body, sig, secret) is True
    assert verify_whatsapp_signature(body, "sha256=deadbeef", secret) is False
    assert verify_whatsapp_signature(body, None, secret) is False


def test_whatsapp_forwarded_scam_routing_and_reply() -> None:
    connector = get_connector("whatsapp")
    assert isinstance(connector, WhatsAppConnector)

    payload = {
        "object": "whatsapp_business_account",
        "entry": [
            {
                "changes": [
                    {
                        "value": {
                            "contacts": [{"profile": {"name": "Alice"}}],
                            "messages": [
                                {
                                    "id": "wamid.HBgLM...",
                                    "from": "15551234567",
                                    "type": "text",
                                    "context": {
                                        "forwarded": True,
                                        "frequently_forwarded": True,
                                    },
                                    "text": {
                                        "body": "URGENT: Claim reward or verify UPI at https://upi-verify.example/pay"
                                    },
                                }
                            ],
                        }
                    }
                ]
            }
        ],
    }

    item = connector.normalize_payload(payload)
    assert item.consent_verified is True
    assert item.metadata["forwarded"] is True
    assert item.metadata["frequently_forwarded"] is True
    assert item.extracted_urls == ["https://upi-verify.example/pay"]

    res = asyncio.run(connector.route_workflow(item))
    assert res.workflow_used == "comms_scan"

    reply = connector.format_reply(res)
    assert "Risk Level:" in reply
    assert "Confidence:" in reply
    assert "Missing threat-intel match does not mean safe." in reply

    dry = asyncio.run(
        send_whatsapp_reply(recipient_phone="15551234567", text=reply)
    )
    assert dry == {"ok": True, "dry_run": True}
