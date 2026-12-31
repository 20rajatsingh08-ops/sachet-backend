"""Encrypted OAuth/integration credential & consent manager backed by integrations & permissions."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any
from uuid import uuid4

from cryptography.fernet import Fernet

from app.core.config import Settings, get_settings
from app.core.logging import get_logger, scrub_text
from app.core.security import FieldEncryptor

logger = get_logger("cyberguard.integration_vault")

ALLOWED_PART2_SCOPES: frozenset[str] = frozenset(
    {
        "email.read_metadata",
        "email.read_headers",
        "whatsapp.forward_intake",
    }
)

_TEST_EPHEMERAL_KEY = Fernet.generate_key().decode("utf-8")


def _resolve_encryption_key(*, key: str = "", settings: Settings | None = None) -> str:
    if key.strip():
        return key.strip()
    active = settings or get_settings()
    if active.field_encryption_key.strip():
        return active.field_encryption_key.strip()
    if active.app_env == "test":
        return _TEST_EPHEMERAL_KEY
    raise ValueError(
        "FIELD_ENCRYPTION_KEY must be configured in non-test environments."
    )


def encrypt_secret(
    plaintext: str,
    *,
    key: str = "",
    settings: Settings | None = None,
) -> str:
    """Encrypt a secret using FIELD_ENCRYPTION_KEY; fails loudly if unconfigured outside test."""
    if not plaintext:
        raise ValueError("Cannot encrypt an empty secret.")
    resolved = _resolve_encryption_key(key=key, settings=settings)
    return FieldEncryptor(resolved).encrypt(plaintext)


def decrypt_secret(
    ciphertext: str,
    *,
    key: str = "",
    settings: Settings | None = None,
) -> str:
    """Decrypt a secret using FIELD_ENCRYPTION_KEY; raises ValueError on tamper/mismatch."""
    if not ciphertext:
        raise ValueError("Cannot decrypt empty ciphertext.")
    resolved = _resolve_encryption_key(key=key, settings=settings)
    return FieldEncryptor(resolved).decrypt(ciphertext)


@dataclass
class VaultIntegrationRecord:
    id: str
    user_id: str
    provider_key: str
    category: str
    display_name: str
    status: str  # connected | disconnected | expired
    consent_enabled: bool
    encrypted_secret: str | None = None
    expires_at: datetime | None = None
    scopes: dict[str, bool] = field(default_factory=dict)
    updated_at: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )

    def to_public_dict(self) -> dict[str, Any]:
        """Serialize integration consent status WITHOUT ever exposing plaintext or raw ciphertext."""
        return {
            "id": self.id,
            "user_id": self.user_id,
            "provider_key": self.provider_key,
            "category": self.category,
            "display_name": self.display_name,
            "status": self.status,
            "consent_enabled": self.consent_enabled,
            "has_encrypted_secret": bool(self.encrypted_secret),
            "expires_at": self.expires_at.isoformat() if self.expires_at else None,
            "scopes": dict(self.scopes),
            "updated_at": self.updated_at,
        }


class IntegrationVaultService:
    """User-scoped encrypted credential & consent manager (integrations + permissions + audit)."""

    def __init__(
        self,
        *,
        encryption_key: str = "",
        settings: Settings | None = None,
    ) -> None:
        self._encryption_key = encryption_key
        self._settings = settings
        self._records: dict[tuple[str, str], VaultIntegrationRecord] = {}
        self.audit_logs: list[dict[str, Any]] = []

    def _record_audit(
        self,
        *,
        user_id: str,
        action: str,
        provider_key: str,
        detail: str,
    ) -> None:
        self.audit_logs.append(
            {
                "id": f"aud_{uuid4().hex[:10]}",
                "user_id": user_id,
                "action": action,
                "provider_key": provider_key,
                "detail": scrub_text(detail),
                "created_at": datetime.now(timezone.utc).isoformat(),
            }
        )

    def upsert_integration_consent(
        self,
        *,
        user_id: str,
        provider_key: str,
        category: str,
        display_name: str,
        scopes: dict[str, bool],
        secret_token: str | None = None,
        expires_in_seconds: int = 3600,
    ) -> dict[str, Any]:
        if not user_id.strip():
            raise ValueError("user_id is required.")

        clean_provider = provider_key.strip().lower()
        clean_scopes = {
            k: bool(v) for k, v in scopes.items() if k in ALLOWED_PART2_SCOPES or k.startswith("ext.")
        }

        existing = self._records.get((user_id, clean_provider))
        enc_secret = existing.encrypted_secret if existing else None
        if secret_token is not None:
            enc_secret = encrypt_secret(
                secret_token,
                key=self._encryption_key,
                settings=self._settings,
            )

        now = datetime.now(timezone.utc)
        expires_at = (
            now + timedelta(seconds=expires_in_seconds)
            if enc_secret is not None
            else None
        )
        record = VaultIntegrationRecord(
            id=existing.id if existing else f"int_{uuid4().hex[:10]}",
            user_id=user_id,
            provider_key=clean_provider,
            category=category,
            display_name=scrub_text(display_name),
            status="connected",
            consent_enabled=True,
            encrypted_secret=enc_secret,
            expires_at=expires_at,
            scopes=clean_scopes,
            updated_at=now.isoformat(),
        )
        self._records[(user_id, clean_provider)] = record
        self._record_audit(
            user_id=user_id,
            action="integration.consent_upserted",
            provider_key=clean_provider,
            detail=f"scopes={sorted(k for k, v in clean_scopes.items() if v)}",
        )
        logger.info(
            "integration_vault.upsert",
            extra={
                "extra_fields": {
                    "user_id": user_id,
                    "provider_key": clean_provider,
                    "has_secret": bool(enc_secret),
                }
            },
        )
        return record.to_public_dict()

    def list_user_consents(
        self,
        user_id: str,
        *,
        requester_id: str | None = None,
    ) -> list[dict[str, Any]]:
        if requester_id is not None and requester_id != user_id:
            raise PermissionError("Cross-tenant consent read denied.")
        return [
            rec.to_public_dict()
            for (uid, _), rec in self._records.items()
            if uid == user_id
        ]

    def revoke_integration_consent(
        self,
        *,
        user_id: str,
        provider_key: str,
        requester_id: str | None = None,
    ) -> dict[str, Any]:
        if requester_id is not None and requester_id != user_id:
            raise PermissionError("Cross-tenant consent revocation denied.")

        clean_provider = provider_key.strip().lower()
        record = self._records.get((user_id, clean_provider))
        if record is None:
            raise KeyError(f"Integration '{clean_provider}' not found for user.")

        record.status = "disconnected"
        record.consent_enabled = False
        record.encrypted_secret = None
        record.expires_at = None
        record.scopes = {k: False for k in record.scopes}
        record.updated_at = datetime.now(timezone.utc).isoformat()

        self._record_audit(
            user_id=user_id,
            action="integration.consent_revoked",
            provider_key=clean_provider,
            detail="Encrypted secret wiped and all scopes revoked.",
        )
        return record.to_public_dict()

    def purge_expired_tokens(self, *, now: datetime | None = None) -> int:
        cutoff = now or datetime.now(timezone.utc)
        purged = 0
        for (uid, prov), rec in self._records.items():
            if rec.encrypted_secret and rec.expires_at and rec.expires_at <= cutoff:
                rec.encrypted_secret = None
                rec.status = "expired"
                rec.updated_at = cutoff.isoformat()
                purged += 1
                self._record_audit(
                    user_id=uid,
                    action="integration.token_expired_purged",
                    provider_key=prov,
                    detail="Expired OAuth/session secret purged automatically.",
                )
        return purged
