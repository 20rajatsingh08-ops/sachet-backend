"""Supabase Auth / JWT verification and Fernet field-encryption helpers."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

import jwt
from cryptography.fernet import Fernet, InvalidToken
from fastapi import Depends, HTTPException, Request, status
from jwt import PyJWKClient

from app.core.config import Settings, get_settings


@dataclass(frozen=True)
class AuthenticatedUser:
    """Normalized authenticated principal derived from verified JWT claims."""

    user_id: str
    email: str | None
    role: str
    workspace_id: str | None
    raw_claims_sub: str


def extract_bearer_or_cookie_token(request: Request, cookie_name: str) -> str | None:
    """Extract JWT from Authorization Bearer header or HttpOnly session cookie."""
    auth_header = request.headers.get("Authorization", "")
    if auth_header.lower().startswith("bearer "):
        token = auth_header[7:].strip()
        if token:
            return token

    cookie_token = request.cookies.get(cookie_name)
    if cookie_token:
        return cookie_token

    return None


def verify_jwt_token(token: str, settings: Settings) -> AuthenticatedUser:
    """Verify JWT signature, issuer, and audience against Supabase JWKS."""
    if not settings.supabase_jwks_url:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="JWT verification is not configured (missing SUPABASE_JWKS_URL).",
        )

    try:
        jwks_client = PyJWKClient(settings.supabase_jwks_url, cache_keys=True)
        signing_key = jwks_client.get_signing_key_from_jwt(token)

        decode_kwargs: dict[str, Any] = {
            "algorithms": ["RS256", "ES256"],
            "audience": settings.supabase_jwt_audience,
        }
        if settings.supabase_jwt_issuer:
            decode_kwargs["issuer"] = settings.supabase_jwt_issuer

        claims = jwt.decode(token, signing_key.key, **decode_kwargs)
    except jwt.ExpiredSignatureError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Session token expired.",
        ) from exc
    except jwt.PyJWTError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid authentication token.",
        ) from exc

    subject = str(claims.get("sub") or "")
    if not subject:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Token missing subject claim.",
        )

    return AuthenticatedUser(
        user_id=subject,
        email=claims.get("email"),
        role=str(claims.get("role") or "analyst"),
        workspace_id=claims.get("workspace_id"),
        raw_claims_sub=subject,
    )


async def get_current_user(
    request: Request,
    settings: Settings = Depends(get_settings),
) -> AuthenticatedUser:
    """FastAPI dependency returning the authenticated user (mock-safe in dev)."""
    token = extract_bearer_or_cookie_token(request, settings.auth_cookie_name)

    if not token:
        if settings.app_env in {"development", "test"} and settings.use_mock_ai:
            return AuthenticatedUser(
                user_id="00000000-0000-0000-0000-000000000001",
                email="demo@cyberguard.ai",
                role="analyst",
                workspace_id="00000000-0000-0000-0000-0000000000aa",
                raw_claims_sub="mock-dev-user",
            )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required.",
        )

    return verify_jwt_token(token, settings)


async def get_extension_user(
    request: Request,
    settings: Settings = Depends(get_settings),
) -> AuthenticatedUser:
    """Authenticate either a scoped Chrome extension link token or a standard user session."""
    token = extract_bearer_or_cookie_token(request, settings.auth_cookie_name)
    if token and token.startswith("cg_ext_"):
        from app.services.chrome_link_tokens import chrome_link_service

        principal = chrome_link_service.verify_token(token, required_scope="extension:scan")
        if principal is None:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid or revoked extension token.",
            )
        return principal

    return await get_current_user(request, settings)


class FieldEncryptor:
    """Fernet symmetric helper for envelope-encrypted secrets at rest."""

    def __init__(self, key: str) -> None:
        if not key:
            raise ValueError("FIELD_ENCRYPTION_KEY must be set to encrypt fields.")
        self._fernet = Fernet(key.encode("utf-8"))

    def encrypt(self, plaintext: str) -> str:
        return self._fernet.encrypt(plaintext.encode("utf-8")).decode("utf-8")

    def decrypt(self, ciphertext: str) -> str:
        try:
            return self._fernet.decrypt(ciphertext.encode("utf-8")).decode("utf-8")
        except InvalidToken as exc:
            raise ValueError("Failed to decrypt ciphertext with configured key.") from exc
