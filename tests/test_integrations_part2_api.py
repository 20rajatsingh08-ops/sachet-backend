"""Integration tests for Part 2 connector routes (OAuth, .eml, WhatsApp, permissions, purge)."""

from __future__ import annotations

import hashlib
import hmac
import json

from cryptography.fernet import Fernet
from fastapi.testclient import TestClient

from app.core.config import Settings, get_settings
from app.core.security import AuthenticatedUser, get_current_user
from app.main import app


def test_part2_oauth_eml_whatsapp_permissions_and_status() -> None:
    fernet_key = Fernet.generate_key().decode("utf-8")
    wa_secret = "wa-part2-secret-xyz"
    wa_verify = "wa-verify-part2"

    app.dependency_overrides[get_settings] = lambda: Settings(
        app_env="test",
        field_encryption_key=fernet_key,
        gmail_client_id="gmail-client-123",
        gmail_redirect_uri="http://localhost:3000/integrations/gmail/callback",
        whatsapp_verify_token=wa_verify,
        whatsapp_app_secret=wa_secret,
    )
    app.dependency_overrides[get_current_user] = lambda: AuthenticatedUser(
        user_id="part2-user-1",
        email="alice@example.test",
        role="analyst",
        workspace_id="ws-1",
        raw_claims_sub="part2-user-1",
    )
    client = TestClient(app)

    try:
        # 1. Status includes all 5 connectors
        st = client.get("/api/v1/integrations/connectors/status")
        assert st.status_code == 200
        platforms = {c["platform"] for c in st.json()}
        assert {"telegram", "youtube", "gmail", "outlook", "whatsapp"}.issubset(platforms)

        # 2. Gmail OAuth start + callback (never returns plaintext token)
        start = client.get("/api/v1/integrations/email/gmail/oauth/start")
        assert start.status_code == 200
        start_json = start.json()
        assert start_json["configured"] is True
        assert "accounts.google.com" in start_json["authorization_url"]
        state = start_json["state"]

        cb = client.post(
            "/api/v1/integrations/email/gmail/oauth/callback",
            json={"code": "auth-code-secret-999", "state": state},
        )
        assert cb.status_code == 200
        cb_json = cb.json()
        assert cb_json["connected"] is True
        assert cb_json["integration"]["has_encrypted_secret"] is True
        assert "auth-code-secret-999" not in str(cb_json)

        # Outlook unconfigured returns configured=False cleanly
        ol_start = client.get("/api/v1/integrations/email/outlook/oauth/start")
        assert ol_start.status_code == 200
        assert ol_start.json()["configured"] is False

        # 3. Parse .eml intake
        eml_resp = client.post(
            "/api/v1/integrations/email/parse-eml",
            json={
                "platform": "gmail",
                "raw_eml": (
                    'From: "ceo@corp.com" <attacker@evil.example>\r\n'
                    "Reply-To: wire@drop.example\r\n"
                    "Subject: Urgent Wire\r\n"
                    "Authentication-Results: mx.google.com; spf=pass; dkim=pass; dmarc=pass\r\n"
                    "Content-Type: text/plain; charset=utf-8\r\n"
                    "\r\n"
                    "Pay at https://evil-pay.example/now\r\n"
                ),
            },
        )
        assert eml_resp.status_code == 200
        eml_json = eml_resp.json()
        assert eml_json["workflow_used"] == "comms_scan"
        assert eml_json["auth_evidence"]["treated_as_evidence_only"] is True
        assert eml_json["auth_evidence"]["spf"] == "pass"
        assert len(eml_json["impersonation_hints"]) == 2

        # 4. WhatsApp GET challenge + POST HMAC + duplicate replay
        chal = client.get(
            "/api/v1/integrations/whatsapp/webhook",
            params={
                "hub.mode": "subscribe",
                "hub.verify_token": wa_verify,
                "hub.challenge": "ch_12345",
            },
        )
        assert chal.status_code == 200
        assert chal.text == "ch_12345"

        wa_payload = {
            "object": "whatsapp_business_account",
            "entry": [
                {
                    "changes": [
                        {
                            "value": {
                                "messages": [
                                    {
                                        "id": "wamid.part2.001",
                                        "from": "15550001111",
                                        "context": {"forwarded": True},
                                        "text": {"body": "Claim prize at https://scam.example/win"},
                                    }
                                ]
                            }
                        }
                    ]
                }
            ],
        }
        raw_bytes = json.dumps(wa_payload).encode("utf-8")
        bad_sig = client.post(
            "/api/v1/integrations/whatsapp/webhook",
            content=raw_bytes,
            headers={"X-Hub-Signature-256": "sha256=bad", "Content-Type": "application/json"},
        )
        assert bad_sig.status_code == 403

        good_sig = "sha256=" + hmac.new(wa_secret.encode("utf-8"), raw_bytes, hashlib.sha256).hexdigest()
        ok_wa = client.post(
            "/api/v1/integrations/whatsapp/webhook",
            content=raw_bytes,
            headers={"X-Hub-Signature-256": good_sig, "Content-Type": "application/json"},
        )
        assert ok_wa.status_code == 200
        assert ok_wa.json()["status"] == "processed"

        dup_wa = client.post(
            "/api/v1/integrations/whatsapp/webhook",
            content=raw_bytes,
            headers={"X-Hub-Signature-256": good_sig, "Content-Type": "application/json"},
        )
        assert dup_wa.status_code == 200
        assert dup_wa.json()["status"] == "duplicate_ignored"

        # 5. Permissions PATCH + purge-expired
        perm = client.patch(
            "/api/v1/integrations/gmail/permissions",
            json={"scopes": {"email.read_metadata": True, "email.read_headers": False}},
        )
        assert perm.status_code == 200
        assert perm.json()["integration"]["scopes"]["email.read_headers"] is False

        purge = client.post("/api/v1/integrations/maintenance/purge-expired")
        assert purge.status_code == 200
        assert "purged_count" in purge.json()
    finally:
        app.dependency_overrides.clear()
