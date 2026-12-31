"""Consolidated contract and security tests covering all 6 integration areas (Parts 1-3)."""

from __future__ import annotations

import hashlib
import hmac
import json
import socket

import pytest
from cryptography.fernet import Fernet
from fastapi.testclient import TestClient

from app.api.v1.endpoints import integrations_connectors, integrations_part2
from app.core.config import Settings, get_settings
from app.core.security import AuthenticatedUser, get_current_user
from app.integrations.connectors import CONNECTOR_REGISTRY, IntegrationPlatform
from app.main import app


def test_all_6_connector_areas_registered_in_registry() -> None:
    expected = {
        IntegrationPlatform.TELEGRAM,
        IntegrationPlatform.YOUTUBE,
        IntegrationPlatform.GMAIL,
        IntegrationPlatform.OUTLOOK,
        IntegrationPlatform.WHATSAPP,
        IntegrationPlatform.SMS,
        IntegrationPlatform.INSTAGRAM,
        IntegrationPlatform.FACEBOOK,
    }
    assert expected.issubset(set(CONNECTOR_REGISTRY.keys()))


def test_all_6_connectors_security_consent_ssrf_and_guardrails(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def _fake_getaddrinfo(host: str, port: int, *_args, **_kwargs):
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("157.240.22.174", port))]

    monkeypatch.setattr(socket, "getaddrinfo", _fake_getaddrinfo)

    fernet_key = Fernet.generate_key().decode("utf-8")
    tg_secret = "tg-contract-secret"
    wa_secret = "wa-contract-secret"

    app.dependency_overrides[get_settings] = lambda: Settings(
        app_env="test",
        field_encryption_key=fernet_key,
        telegram_webhook_secret=tg_secret,
        whatsapp_app_secret=wa_secret,
        whatsapp_verify_token="wa-verify-contract",
        gmail_client_id="gmail-contract-id",
    )
    app.dependency_overrides[get_current_user] = lambda: AuthenticatedUser(
        user_id="contract-user-1",
        email="contract@example.test",
        role="user",
        workspace_id="ws-contract",
        raw_claims_sub="contract-user-1",
    )
    client = TestClient(app)

    try:
        # 1. Telegram: 403 on bad secret, replay dedup on duplicate update_id, 429 on rate limit
        bad_tg = client.post(
            "/api/v1/integrations/telegram/webhook",
            headers={"X-Telegram-Bot-Api-Secret-Token": "wrong"},
            json={"update_id": 9100, "message": {"chat": {"id": 9500, "type": "private"}, "text": "/start"}},
        )
        assert bad_tg.status_code == 403

        good_tg_payload = {
            "update_id": 9101,
            "message": {"chat": {"id": 9500, "type": "private"}, "text": "/check https://example.com"},
        }
        tg1 = client.post(
            "/api/v1/integrations/telegram/webhook",
            headers={"X-Telegram-Bot-Api-Secret-Token": tg_secret},
            json=good_tg_payload,
        )
        assert tg1.status_code == 200
        assert tg1.json()["status"] == "processed"

        tg_dup = client.post(
            "/api/v1/integrations/telegram/webhook",
            headers={"X-Telegram-Bot-Api-Secret-Token": tg_secret},
            json=good_tg_payload,
        )
        assert tg_dup.status_code == 200
        assert tg_dup.json()["status"] == "duplicate_ignored"

        # Exceed per-chat rate limit (20 requests/min)
        rate_limited = False
        for i in range(22):
            r = client.post(
                "/api/v1/integrations/telegram/webhook",
                headers={"X-Telegram-Bot-Api-Secret-Token": tg_secret},
                json={
                    "update_id": 9200 + i,
                    "message": {"chat": {"id": 9500, "type": "private"}, "text": "/help"},
                },
            )
            if r.status_code == 429:
                rate_limited = True
                break
        assert rate_limited is True

        # 2. YouTube: rejects spoofed/SSRF host
        yt_bad = client.post(
            "/api/v1/integrations/youtube/analyze",
            json={"url": "https://evil-youtube.test/watch?v=abc12345678"},
        )
        assert yt_bad.status_code == 400

        # 3. Gmail/Outlook: OAuth callback never returns plaintext token; SPF/DKIM/DMARC = evidence only
        oauth_start = client.get("/api/v1/integrations/email/gmail/oauth/start")
        assert oauth_start.status_code == 200
        state = oauth_start.json()["state"]
        cb = client.post(
            "/api/v1/integrations/email/gmail/oauth/callback",
            json={"code": "super-secret-oauth-code-999", "state": state},
        )
        assert cb.status_code == 200
        assert "super-secret-oauth-code-999" not in json.dumps(cb.json())

        eml = client.post(
            "/api/v1/integrations/email/parse-eml",
            json={
                "platform": "outlook",
                "raw_eml": (
                    "From: Bank <alert@trusted.test>\r\n"
                    "Reply-To: attacker@evil.test\r\n"
                    "Authentication-Results: spf=pass dkim=pass dmarc=pass\r\n\r\n"
                    "Verify now."
                ),
            },
        )
        assert eml.status_code == 200
        assert eml.json()["auth_evidence"]["treated_as_evidence_only"] is True

        # 4. WhatsApp: 403 on bad HMAC signature & replay dedup on duplicate message ID
        wa_body = json.dumps(
            {
                "entry": [
                    {
                        "changes": [
                            {
                                "value": {
                                    "messages": [
                                        {
                                            "id": "wamid.contract.9101",
                                            "from": "15550199",
                                            "text": {"body": "Check https://example.com"},
                                            "context": {"forwarded": True},
                                        }
                                    ]
                                }
                            }
                        ]
                    }
                ]
            }
        ).encode("utf-8")
        bad_wa = client.post(
            "/api/v1/integrations/whatsapp/webhook",
            headers={"X-Hub-Signature-256": "sha256=deadbeef", "Content-Type": "application/json"},
            content=wa_body,
        )
        assert bad_wa.status_code == 403

        good_sig = "sha256=" + hmac.new(wa_secret.encode("utf-8"), wa_body, hashlib.sha256).hexdigest()
        wa1 = client.post(
            "/api/v1/integrations/whatsapp/webhook",
            headers={"X-Hub-Signature-256": good_sig, "Content-Type": "application/json"},
            content=wa_body,
        )
        assert wa1.status_code == 200
        assert wa1.json()["status"] == "processed"

        wa2 = client.post(
            "/api/v1/integrations/whatsapp/webhook",
            headers={"X-Hub-Signature-256": good_sig, "Content-Type": "application/json"},
            content=wa_body,
        )
        assert wa2.status_code == 200
        assert wa2.json()["status"] == "duplicate_ignored"

        # 5. SMS: consent enforcement & OTP/phone redaction
        sms_unconsented = client.post(
            "/api/v1/integrations/sms/intake",
            json={"message_text": "OTP 123456", "source_mode": "share_sheet", "consent_verified": False},
        )
        assert sms_unconsented.status_code == 403

        sms_ok = client.post(
            "/api/v1/integrations/sms/intake",
            json={
                "sender_handle": "+15550199999",
                "message_text": "Your OTP is 774411. Call +1 415 555 0122",
                "source_mode": "share_sheet",
                "consent_verified": True,
            },
        )
        assert sms_ok.status_code == 200
        assert "774411" not in sms_ok.json()["indicators"]["redacted_text"]
        assert "415 555 0122" not in sms_ok.json()["indicators"]["redacted_text"]

        # 6. Social Share: SSRF blocked & consent enforced
        soc_ssrf = client.post(
            "/api/v1/integrations/social/share",
            json={
                "platform": "instagram",
                "shared_url": "http://127.0.0.1:8080/internal",
                "consent_verified": True,
            },
        )
        assert soc_ssrf.status_code == 400

        soc_unconsented = client.post(
            "/api/v1/integrations/social/share",
            json={
                "platform": "facebook",
                "shared_url": "https://facebook.com/post/123",
                "consent_verified": False,
            },
        )
        assert soc_unconsented.status_code == 403
    finally:
        app.dependency_overrides.clear()
