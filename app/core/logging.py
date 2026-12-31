"""Structured JSON logging with mandatory PII and secret scrubbing."""

from __future__ import annotations

import json
import logging
import re
import sys
from datetime import datetime, timezone
from typing import Any

SENSITIVE_KEYS = frozenset(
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
        "set-cookie",
        "token",
        "bot_token",
        "webhook_secret",
        "telegram_bot_token",
        "telegram_webhook_secret",
        "whatsapp_app_secret",
        "whatsapp_access_token",
        "gmail_client_secret",
        "outlook_client_secret",
        "sender_handle",
        "phone",
        "phone_number",
        "field_encryption_key",
        "s3_secret_access_key",
        "openai_api_key",
        "anthropic_api_key",
        "gemini_api_key",
    }
)

_SECRET_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (
        re.compile(
            r"\b(?:sk-[A-Za-z0-9_-]{12,}|cg_(?:live|test)_[A-Za-z0-9_-]{8,}"
            r"|ghp_[A-Za-z0-9]{16,}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{20,}"
            r"|\d{6,}:[A-Za-z0-9_-]{20,})\b"
        ),
        "[API_KEY_REDACTED]",
    ),
    (
        re.compile(
            r"(?:Bearer\s+[A-Za-z0-9\-._~+/]+=*"
            r"|eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{6,})",
            re.IGNORECASE,
        ),
        "[CREDENTIAL_REDACTED]",
    ),
    (
        re.compile(r"(?:password|passwd|pwd|secret)\s*[:=]\s*['\"]?[^\s'\",;]{4,}['\"]?", re.I),
        "[CREDENTIAL_REDACTED]",
    ),
    (
        re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
        "[EMAIL_REDACTED]",
    ),
    (
        re.compile(r"\b(?:\d{4}[\s-]){3}\d{4}\b"),
        "[CARD_REDACTED]",
    ),
    (
        re.compile(
            r"(?:\+\d{1,3}[\s.-]?\(?\d{2,4}\)?[\s.-]?\d{3,4}[\s.-]?\d{3,4}|\(\d{3}\)\s*\d{3}[-.\s]?\d{4})"
        ),
        "[PHONE_REDACTED]",
    ),
)


def scrub_text(text: str) -> str:
    """Mask secret-like tokens and common PII patterns from a string."""
    cleaned = text
    for pattern, replacement in _SECRET_PATTERNS:
        cleaned = pattern.sub(replacement, cleaned)
    return cleaned


def scrub_value(value: Any) -> Any:
    """Recursively sanitize dicts, lists, and strings prior to log emission."""
    if isinstance(value, str):
        return scrub_text(value)
    if isinstance(value, dict):
        result: dict[str, Any] = {}
        for key, item in value.items():
            if str(key).lower() in SENSITIVE_KEYS:
                result[str(key)] = "[REDACTED]"
            else:
                result[str(key)] = scrub_value(item)
        return result
    if isinstance(value, (list, tuple)):
        return [scrub_value(item) for item in value]
    return value


class JsonScrubbingFormatter(logging.Formatter):
    """Formats log records as single-line JSON after secret/PII redaction."""

    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, Any] = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "message": scrub_text(record.getMessage()),
        }

        request_id = getattr(record, "request_id", None)
        if request_id:
            payload["request_id"] = scrub_text(str(request_id))

        extra_fields = getattr(record, "extra_fields", None)
        if isinstance(extra_fields, dict):
            payload["fields"] = scrub_value(extra_fields)

        if record.exc_info:
            payload["exception_type"] = (
                record.exc_info[0].__name__ if record.exc_info[0] else "Exception"
            )

        return json.dumps(payload, default=str)


def configure_logging(level: str = "INFO") -> None:
    """Configure root stdlib logging with mandatory secret-scrubbing JSON output."""
    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(JsonScrubbingFormatter())

    root = logging.getLogger()
    root.handlers.clear()
    root.addHandler(handler)
    root.setLevel(getattr(logging, level.upper(), logging.INFO))


def get_logger(name: str) -> logging.Logger:
    """Return a named logger configured with the scrubbing formatter."""
    return logging.getLogger(name)
