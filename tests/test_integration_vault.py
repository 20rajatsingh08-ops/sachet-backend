"""Unit tests for encrypted OAuth/integration credential & consent manager."""

from __future__ import annotations

import logging
from datetime import datetime, timedelta, timezone

import pytest
from cryptography.fernet import Fernet

from app.core.config import Settings
from app.services.integration_vault import (
    IntegrationVaultService,
    decrypt_secret,
    encrypt_secret,
)


def test_encrypt_decrypt_roundtrip_tamper_and_missing_key() -> None:
    key = Fernet.generate_key().decode("utf-8")
    raw_token = "oauth-access-token-secret-998877"

    cipher = encrypt_secret(raw_token, key=key)
    assert raw_token not in cipher
    assert decrypt_secret(cipher, key=key) == raw_token

    # Tampered ciphertext must fail loudly
    tampered = cipher[:-4] + ("AAAA" if not cipher.endswith("AAAA") else "BBBB")
    with pytest.raises(ValueError, match="decrypt"):
        decrypt_secret(tampered, key=key)

    # Missing key in non-test environment must fail loudly
    prod_settings = Settings(app_env="production", field_encryption_key="")
    with pytest.raises(ValueError, match="FIELD_ENCRYPTION_KEY"):
        encrypt_secret(raw_token, settings=prod_settings)


def test_vault_scopes_ownership_revocation_and_ttl_purge(
    caplog: pytest.LogCaptureFixture,
) -> None:
    caplog.set_level(logging.INFO)
    key = Fernet.generate_key().decode("utf-8")
    vault = IntegrationVaultService(encryption_key=key)

    secret = "ya29.super-secret-oauth-token-12345"
    created = vault.upsert_integration_consent(
        user_id="user_a",
        provider_key="gmail",
        category="email",
        display_name="Gmail Metadata",
        scopes={
            "email.read_metadata": True,
            "email.read_headers": False,
        },
        secret_token=secret,
        expires_in_seconds=60,
    )
    assert created["status"] == "connected"
    assert created["has_encrypted_secret"] is True
    assert created["scopes"] == {
        "email.read_metadata": True,
        "email.read_headers": False,
    }
    assert secret not in str(created)

    # Cross-tenant read & revoke blocked with PermissionError
    with pytest.raises(PermissionError):
        vault.list_user_consents("user_a", requester_id="user_b")
    with pytest.raises(PermissionError):
        vault.revoke_integration_consent(
            user_id="user_a", provider_key="gmail", requester_id="user_b"
        )

    # TTL expiry purge clears secret and logs audit event without PII/secrets
    future = datetime.now(timezone.utc) + timedelta(minutes=5)
    purged_count = vault.purge_expired_tokens(now=future)
    assert purged_count == 1
    listed = vault.list_user_consents("user_a", requester_id="user_a")
    assert listed[0]["status"] == "expired"
    assert listed[0]["has_encrypted_secret"] is False

    # Explicit revoke clears scopes & consent
    revoked = vault.revoke_integration_consent(
        user_id="user_a", provider_key="gmail", requester_id="user_a"
    )
    assert revoked["status"] == "disconnected"
    assert revoked["consent_enabled"] is False
    assert revoked["scopes"]["email.read_metadata"] is False

    # Verify secret never leaked into audit logs or Python logger
    all_logs = str(vault.audit_logs) + " ".join(r.getMessage() for r in caplog.records)
    assert secret not in all_logs
