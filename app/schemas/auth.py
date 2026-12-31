"""Auth request and response schemas."""

from __future__ import annotations

from pydantic import BaseModel, Field


class AuthRegisterRequest(BaseModel):
    name: str = Field(min_length=2, max_length=160)
    email: str = Field(min_length=5, max_length=320)
    password: str = Field(min_length=8, max_length=128)
    organization: str | None = Field(default=None, max_length=160)
    acceptedTerms: bool = True


class AuthLoginRequest(BaseModel):
    email: str = Field(min_length=5, max_length=320)
    password: str = Field(min_length=6, max_length=128)


class UserProfileResponse(BaseModel):
    id: str
    name: str
    email: str
    role: str
    organization: str | None = None
    avatarInitials: str
    onboardingComplete: bool = False


class AuthSessionResponse(BaseModel):
    user: UserProfileResponse
    accessToken: str
    refreshToken: str | None = None
    tokenType: str = "bearer"
    expiresIn: int = 3600
