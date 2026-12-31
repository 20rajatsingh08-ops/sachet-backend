"""Auth service layer (decoupled from FastAPI routes, zero raw password logging)."""

from __future__ import annotations

from uuid import uuid4

from app.core.logging import get_logger
from app.schemas.auth import (
    AuthLoginRequest,
    AuthRegisterRequest,
    AuthSessionResponse,
    UserProfileResponse,
)

logger = get_logger("cyberguard.auth")


def _initials(name: str) -> str:
    parts = [p for p in name.strip().split() if p]
    if not parts:
        return "CG"
    if len(parts) == 1:
        return parts[0][:2].upper()
    return f"{parts[0][0]}{parts[-1][0]}".upper()


class AuthService:
    """Handles register/login session creation (mock-safe prior to live Supabase proxy)."""

    def register(self, body: AuthRegisterRequest) -> AuthSessionResponse:
        email = body.email.strip().lower()
        user_id = str(uuid4())
        logger.info("auth.register", extra={"extra_fields": {"user_id": user_id}})
        return AuthSessionResponse(
            user=UserProfileResponse(
                id=user_id,
                name=body.name.strip(),
                email=email,
                role="individual",
                organization=body.organization.strip() if body.organization else None,
                avatarInitials=_initials(body.name),
                onboardingComplete=False,
            ),
            accessToken=f"mock_tok_{uuid4().hex}",
            refreshToken=f"mock_ref_{uuid4().hex}",
            expiresIn=3600,
        )

    def login(self, body: AuthLoginRequest) -> AuthSessionResponse:
        email = body.email.strip().lower()
        name = email.split("@")[0].replace(".", " ").replace("_", " ").title()
        user_id = "00000000-0000-0000-0000-000000000001" if email == "demo@cyberguard.ai" else str(uuid4())
        logger.info("auth.login", extra={"extra_fields": {"user_id": user_id}})
        return AuthSessionResponse(
            user=UserProfileResponse(
                id=user_id,
                name="Alex Morgan" if email == "demo@cyberguard.ai" else name,
                email=email,
                role="analyst",
                organization="SACHET Labs" if email == "demo@cyberguard.ai" else None,
                avatarInitials=_initials("Alex Morgan" if email == "demo@cyberguard.ai" else name),
                onboardingComplete=email == "demo@cyberguard.ai",
            ),
            accessToken=f"mock_tok_{uuid4().hex}",
            refreshToken=f"mock_ref_{uuid4().hex}",
            expiresIn=3600,
        )
