"""Scoped, revocable Chrome extension link-token service (stores SHA-256 hashes only)."""

from __future__ import annotations

import hashlib
import secrets
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import TYPE_CHECKING, Any

from app.core.logging import get_logger
from app.services.integration_vault import IntegrationVaultService

if TYPE_CHECKING:
    from app.core.security import AuthenticatedUser

logger = get_logger("cyberguard.chrome_link_tokens")

DEFAULT_EXTENSION_SCOPE = "extension:scan"


def _hash_token(raw_token: str) -> str:
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


@dataclass
class ChromeTokenRecord:
    token_hash: str
    user_id: str
    scope: str
    expires_at: datetime
    revoked: bool = False


class ChromeLinkTokenService:
    """Issues short-lived, revocable scoped tokens for the Chrome MV3 extension."""

    def __init__(self, *, vault: IntegrationVaultService | None = None) -> None:
        self._vault = vault or IntegrationVaultService()
        self._by_hash: dict[str, ChromeTokenRecord] = {}
        self._active_by_user: dict[str, str] = {}

    def issue_token(
        self,
        *,
        user_id: str,
        ttl_seconds: int = 86_400,
        scope: str = DEFAULT_EXTENSION_SCOPE,
    ) -> dict[str, str]:
        if not user_id.strip():
            raise ValueError("user_id is required.")

        # Revoke any prior active extension token for this user.
        prev_hash = self._active_by_user.get(user_id)
        if prev_hash and prev_hash in self._by_hash:
            self._by_hash[prev_hash].revoked = True

        raw_token = f"cg_ext_{secrets.token_urlsafe(32)}"
        token_hash = _hash_token(raw_token)
        expires_at = datetime.now(timezone.utc) + timedelta(seconds=max(60, ttl_seconds))

        self._by_hash[token_hash] = ChromeTokenRecord(
            token_hash=token_hash,
            user_id=user_id,
            scope=scope,
            expires_at=expires_at,
            revoked=False,
        )
        self._active_by_user[user_id] = token_hash

        # Record hashed reference in vault (never storing or logging raw_token).
        self._vault.upsert_integration_consent(
            user_id=user_id,
            provider_key="chrome_extension",
            category="extension",
            display_name="Chrome Extension",
            scopes={scope: True},
            secret_token=token_hash,
            expires_in_seconds=max(60, ttl_seconds),
        )
        logger.info(
            "chrome_extension.link_token_issued",
            extra={"extra_fields": {"scope": scope, "ttl_seconds": ttl_seconds}},
        )

        return {
            "token": raw_token,
            "expires_at": expires_at.isoformat(),
            "scope": scope,
        }

    def verify_token(
        self,
        raw_token: str,
        *,
        required_scope: str = DEFAULT_EXTENSION_SCOPE,
    ) -> AuthenticatedUser | None:
        from app.core.security import AuthenticatedUser

        if not raw_token.startswith("cg_ext_"):
            return None
        token_hash = _hash_token(raw_token)
        rec = self._by_hash.get(token_hash)
        if rec is None or rec.revoked:
            return None
        if datetime.now(timezone.utc) >= rec.expires_at:
            rec.revoked = True
            return None
        if rec.scope != required_scope:
            return None

        return AuthenticatedUser(
            user_id=rec.user_id,
            email=None,
            role="extension",
            workspace_id=None,
            raw_claims_sub=rec.user_id,
        )

    def revoke_user_tokens(self, user_id: str) -> dict[str, Any]:
        active_hash = self._active_by_user.pop(user_id, None)
        revoked_any = False
        if active_hash and active_hash in self._by_hash:
            self._by_hash[active_hash].revoked = True
            revoked_any = True

        try:
            self._vault.revoke_integration_consent(
                user_id=user_id,
                provider_key="chrome_extension",
            )
            revoked_any = True
        except KeyError:
            pass

        logger.info(
            "chrome_extension.link_token_revoked",
            extra={"extra_fields": {"revoked": revoked_any}},
        )
        return {"revoked": True, "had_active_token": revoked_any}


chrome_link_service = ChromeLinkTokenService()
