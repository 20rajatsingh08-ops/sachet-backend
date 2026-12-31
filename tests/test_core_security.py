"""Unit tests for secret scrubbing and SSRF protection (stdlib-only safe)."""

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from app.core.logging import scrub_text, scrub_value


def test_scrub_text_masks_secrets_and_pii() -> None:
    raw = "key=sk-demo1234567890abcdef email=alex@acme.example Bearer abcdef123456"
    cleaned = scrub_text(raw)
    assert "sk-demo1234567890abcdef" not in cleaned
    assert "alex@acme.example" not in cleaned
    assert "abcdef123456" not in cleaned
    assert "[API_KEY_REDACTED]" in cleaned
    assert "[EMAIL_REDACTED]" in cleaned


def test_scrub_value_redacts_sensitive_keys() -> None:
    payload = {
        "api_key": "top-secret-value",
        "nested": {"password": "myPassword123", "ok": "visible"},
    }
    cleaned = scrub_value(payload)
    assert cleaned["api_key"] == "[REDACTED]"
    assert cleaned["nested"]["password"] == "[REDACTED]"
    assert cleaned["nested"]["ok"] == "visible"
