"""Privacy redaction schemas matching validatePrivacyCheckResponse."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field

PrivacyCategory = Literal["email", "phone", "address", "api_key", "credential"]


class PrivacyCheckRequest(BaseModel):
    content: str = Field(max_length=50_000)
    redactCategories: list[PrivacyCategory] = Field(
        default_factory=lambda: ["email", "phone", "address", "api_key", "credential"]
    )


class PrivacyCheckResponse(BaseModel):
    sanitizedText: str
    entityCount: int = Field(ge=0)
    categoriesFound: list[str] = Field(default_factory=list)
    zeroRetentionConfirmed: bool = True
    unknownSections: list[str] = Field(default_factory=list)
    saferPrompt: str = ""
