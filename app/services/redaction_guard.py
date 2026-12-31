"""Mandatory pre-LLM and pre-telemetry PII/secret redaction guard."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

# Ordered from highest-specificity secrets to general PII.
_REDACTION_RULES: tuple[tuple[str, re.Pattern[str], str], ...] = (
    (
        "api_key",
        re.compile(
            r"\b(?:sk-[A-Za-z0-9_-]{12,}|cg_(?:live|test)_[A-Za-z0-9_-]{8,}"
            r"|ghp_[A-Za-z0-9]{16,}|gho_[A-Za-z0-9]{16,}"
            r"|xox[bpars]-[A-Za-z0-9-]{10,}"
            r"|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{20,})\b"
        ),
        "[API_KEY_REDACTED]",
    ),
    (
        "credential",
        re.compile(
            r"(?:Bearer\s+[A-Za-z0-9\-._~+/]+=*"
            r"|eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{6,})",
            re.IGNORECASE,
        ),
        "[CREDENTIAL_REDACTED]",
    ),
    (
        "credential",
        re.compile(
            r"(?:password|passwd|pwd|secret|client_secret|api_key)\s*[:=]\s*['\"]?[^\s'\",;]{4,}['\"]?",
            re.IGNORECASE,
        ),
        "[CREDENTIAL_REDACTED]",
    ),
    (
        "email",
        re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
        "[EMAIL_REDACTED]",
    ),
    (
        "ssn",
        re.compile(r"\b(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b"),
        "[SSN_REDACTED]",
    ),
    (
        "card",
        re.compile(r"\b(?:\d{4}[\s-]){3}\d{4}\b"),
        "[CARD_REDACTED]",
    ),
    (
        "phone",
        re.compile(r"(?<!\w)(?:\+?\d{1,3}[\s.-]?)?\(?\d{3}\)?[\s.-]\d{3}[\s.-]\d{4}(?!\w)"),
        "[PHONE_REDACTED]",
    ),
    (
        "ip_address",
        re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b"),
        "[IP_REDACTED]",
    ),
)

_SENSITIVE_DICT_KEYS = frozenset(
    {
        "password",
        "passwd",
        "pwd",
        "secret",
        "api_key",
        "apikey",
        "access_token",
        "refresh_token",
        "authorization",
        "cookie",
        "token",
        "client_secret",
        "field_encryption_key",
    }
)


class UnredactedSecretError(ValueError):
    """Raised when a strict pre-flight check detects unredacted secrets."""


@dataclass(frozen=True)
class RedactionHit:
    """Metadata only — never stores the original sensitive value."""

    category: str
    placeholder: str
    count: int


@dataclass(frozen=True)
class RedactionResult:
    sanitized_text: str
    redacted: bool
    total_count: int
    categories: tuple[str, ...]
    hits: tuple[RedactionHit, ...] = field(default_factory=tuple)

    @property
    def safer_prompt(self) -> str:
        if not self.sanitized_text.strip():
            return ""
        if not self.redacted:
            return self.sanitized_text
        return (
            "Analyze the redacted content below. Do not attempt to guess or infer "
            "any [REDACTED] placeholders:\n\n"
            f"{self.sanitized_text}"
        )

    def to_metadata_dict(self) -> dict[str, Any]:
        return {
            "redacted": self.redacted,
            "totalCount": self.total_count,
            "categories": list(self.categories),
            "hits": [
                {"category": h.category, "placeholder": h.placeholder, "count": h.count}
                for h in self.hits
            ],
        }


class RedactionGuard:
    """Scrubs secrets and PII before external LLM calls or telemetry writes."""

    def redact(
        self,
        text: str,
        *,
        enabled_categories: set[str] | None = None,
    ) -> RedactionResult:
        if not text:
            return RedactionResult(
                sanitized_text="",
                redacted=False,
                total_count=0,
                categories=(),
                hits=(),
            )

        cleaned = text
        counts_by_cat: dict[tuple[str, str], int] = {}

        for category, pattern, placeholder in _REDACTION_RULES:
            if enabled_categories is not None and category not in enabled_categories:
                continue
            cleaned, n = pattern.subn(placeholder, cleaned)
            if n > 0:
                key = (category, placeholder)
                counts_by_cat[key] = counts_by_cat.get(key, 0) + n

        hits = tuple(
            RedactionHit(category=cat, placeholder=ph, count=cnt)
            for (cat, ph), cnt in counts_by_cat.items()
        )
        categories = tuple(sorted({h.category for h in hits}))
        total = sum(h.count for h in hits)
        return RedactionResult(
            sanitized_text=cleaned,
            redacted=total > 0,
            total_count=total,
            categories=categories,
            hits=hits,
        )

    def assert_no_raw_secrets(self, text: str) -> None:
        """Fail closed if high-risk credentials or API keys remain in outbound payload."""
        check = self.redact(text, enabled_categories={"api_key", "credential"})
        if check.redacted:
            raise UnredactedSecretError(
                f"Outbound payload blocked: unredacted categories={list(check.categories)}"
            )

    def redact_for_telemetry(self, payload: Any) -> Any:
        """Recursively scrub secrets and PII from telemetry dicts/lists/strings."""
        if isinstance(payload, str):
            return self.redact(payload).sanitized_text
        if isinstance(payload, dict):
            cleaned: dict[str, Any] = {}
            for key, value in payload.items():
                if str(key).lower() in _SENSITIVE_DICT_KEYS:
                    cleaned[str(key)] = "[REDACTED]"
                else:
                    cleaned[str(key)] = self.redact_for_telemetry(value)
            return cleaned
        if isinstance(payload, (list, tuple)):
            return [self.redact_for_telemetry(item) for item in payload]
        return payload


redaction_guard = RedactionGuard()
