"""Focused security tests for the 3 production enforcement gaps (Principles 5, 6, 11, 13)."""

from __future__ import annotations

import inspect
import json
from datetime import datetime, timedelta, timezone

import pytest
from cryptography.fernet import Fernet
from fastapi.testclient import TestClient

from app.core.config import Settings, get_settings
from app.core.logging import scrub_text, scrub_value
from app.integrations.connectors import email_providers, telegram, whatsapp, youtube
from app.integrations.llm_gateway import LLMGateway, LLMRequest, MockLLMAdapter
from app.main import app
from app.services.integration_vault import IntegrationVaultService, encrypt_secret
from app.services.redaction_guard import RedactionResult, UnredactedSecretError
from app.workers.celery_app import celery_app
from app.workers.tasks import execute_purge_expired_tokens_task


def test_masked_audit_logs_and_error_payloads_strip_raw_pii_and_tokens() -> None:
    raw = {
        "bot_token": "123456789:ABCDEFGHIJKLMNOPQRSTUVWXYZ_12345",
        "access_token": "ya29.super-secret-oauth-token",
        "webhook_secret": "whsec_abcdef123456",
        "sender_handle": "+1 415 555 0199",
        "note": "Contact alice@example.com or +1 415 555 0199 with sk-proj-1234567890abcdef",
    }
    scrubbed = scrub_value(raw)
    serialized = json.dumps(scrubbed)
    assert "123456789:ABCDEFGHIJKLMNOPQRSTUVWXYZ_12345" not in serialized
    assert "ya29.super-secret-oauth-token" not in serialized
    assert "whsec_abcdef123456" not in serialized
    assert "alice@example.com" not in serialized
    assert "415 555 0199" not in serialized
    assert "sk-proj-1234567890abcdef" not in serialized

    # 422 validation error never echoes raw secret values
    client = TestClient(app)
    resp = client.post(
        "/api/v1/integrations/sms/intake",
        json={"message_text": ""},  # fails min_length=1 validation
    )
    assert resp.status_code == 422
    assert resp.json()["code"] == "VALIDATION_ERROR"

    # scrub_text masks Telegram bot tokens & phone numbers directly
    masked_msg = scrub_text("token 987654321:ABCDefghIJKLmnopQRSTuvwxYZ123 and +1 415 555 0188")
    assert "987654321:ABCDefghIJKLmnopQRSTuvwxYZ123" not in masked_msg
    assert "415 555 0188" not in masked_msg


def test_field_encryption_key_fails_closed_in_production() -> None:
    prod_settings = Settings(app_env="production", field_encryption_key="")
    with pytest.raises(ValueError, match="FIELD_ENCRYPTION_KEY"):
        encrypt_secret("oauth-secret-token", settings=prod_settings)


def test_connectors_disable_redirects_and_gateway_enforces_prod_redaction(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    for fn in (
        telegram.send_telegram_reply,
        youtube.fetch_youtube_metadata,
        whatsapp.send_whatsapp_reply,
        email_providers.GmailConnector.fetch_message_metadata,
        email_providers.OutlookConnector.fetch_message_metadata,
    ):
        src = inspect.getsource(fn)
        assert "follow_redirects=False" in src

    class _BypassGuard:
        def redact(self, text: str) -> RedactionResult:
            return RedactionResult(
                sanitized_text=text,
                redacted=False,
                total_count=0,
                categories=(),
            )

        def assert_no_raw_secrets(self, text: str) -> None:
            return None

    monkeypatch.setattr(
        "app.integrations.llm_gateway.get_settings",
        lambda: Settings(app_env="production", enable_demo_replay=False),
    )
    gateway = LLMGateway(
        providers=[MockLLMAdapter()],
        guard=_BypassGuard(),  # type: ignore[arg-type]
    )
    with pytest.raises(UnredactedSecretError):
        gateway.invoke(
            LLMRequest(
                system_prompt="Analyze",
                user_prompt="My key is sk-live-1234567890abcdef1234",
            )
        )

    assert Settings(app_env="production").enable_demo_replay is False


def test_purge_expired_tokens_worker_task_and_beat_schedule() -> None:
    assert "purge-expired-integration-tokens" in celery_app.conf.beat_schedule
    assert (
        celery_app.conf.beat_schedule["purge-expired-integration-tokens"]["task"]
        == "cyberguard.integrations.purge_expired"
    )

    key = Fernet.generate_key().decode("utf-8")
    vault = IntegrationVaultService(
        encryption_key=key,
        settings=Settings(app_env="production", field_encryption_key=key),
    )
    vault.upsert_integration_consent(
        user_id="user-ret-1",
        provider_key="gmail",
        category="email",
        display_name="Gmail",
        scopes={"email.read_metadata": True},
        secret_token="expired-secret-token",
        expires_in_seconds=1,
    )
    rec = vault._records[("user-ret-1", "gmail")]
    rec.expires_at = datetime.now(timezone.utc) - timedelta(minutes=5)

    out = execute_purge_expired_tokens_task(vault=vault)
    assert out["purged_count"] == 1
    assert rec.encrypted_secret is None
    assert rec.status == "expired"
    assert any(
        a["action"] == "integration.token_expired_purged"
        and "expired-secret-token" not in json.dumps(a)
        for a in vault.audit_logs
    )
