"""Unit tests for Agent 5 (Privacy Guardian) secret/PII detection, OCR fallback, and zero leakage."""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[4]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

HEX_COLOR_RE = re.compile(r"#[0-9a-fA-F]{3,8}\b")


def test_secret_pii_entropy_detection_and_zero_raw_leakage() -> None:
    pytest.importorskip("pydantic")
    from app.agents.privacy_guardian import PrivacyGuardianService, PrivacyScanInput

    api_key = "sk-live-1234567890abcdefghijklmnop"
    jwt_tok = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.signature123456"
    priv_key = "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEAtestkey\n-----END RSA PRIVATE KEY-----"
    random_secret = "aB9kL2mN8pQ4rS7tU1vW5xY3zC6dE0fG"
    password = "password=SuperSecretPass99"
    email = "alice@company.example"
    phone = "+1-555-234-5678"
    address = "742 Evergreen Terrace Street"

    raw = (
        f"Key: {api_key}\n"
        f"JWT: {jwt_tok}\n"
        f"{priv_key}\n"
        f"Token: {random_secret}\n"
        f"{password}\n"
        f"Contact {email}, call {phone}, mail {address}."
    )

    svc = PrivacyGuardianService()
    out = svc.analyze(PrivacyScanInput(task_id="pg-1", prompt=raw, local_only=True))

    assert out.status == "complete"
    assert out.redaction.local_only_enforced is True
    assert out.risk_signal is not None and out.risk_signal >= 90.0

    counts = out.redaction.entity_counts
    assert counts.get("API_KEY", 0) >= 1
    assert counts.get("PRIVATE_KEY", 0) >= 1
    assert counts.get("JWT", 0) >= 1
    assert counts.get("PASSWORD", 0) >= 1
    assert counts.get("EMAIL", 0) >= 1
    assert counts.get("PHONE", 0) >= 1
    assert counts.get("STREET_ADDRESS", 0) >= 1
    assert counts.get("HIGH_ENTROPY_SECRET", 0) >= 1

    # ZERO raw secrets or PII anywhere in serialized PrivacyFindingOutput!
    serialized = json.dumps(out.model_dump())
    for secret_val in (
        api_key,
        jwt_tok,
        "MIIEowIBAAKCAQEAtestkey",
        random_secret,
        "SuperSecretPass99",
        email,
        phone,
        address,
    ):
        assert secret_val not in serialized

    # Verify zero hardcoded hex colors in package files.
    pkg_dir = ROOT / "app/agents/privacy_guardian"
    for py_file in pkg_dir.glob("*.py"):
        assert HEX_COLOR_RE.search(py_file.read_text(encoding="utf-8")) is None


def test_ocr_failure_fallbacks_and_empty_unknown() -> None:
    pytest.importorskip("pydantic")
    from app.agents.privacy_guardian import (
        PrivacyGuardianService,
        PrivacyScanInput,
        extract_ocr_text_safe,
    )

    # Unsupported MIME rejected gracefully.
    bad_mime = extract_ocr_text_safe(b"<html>hi</html>", "text/html")
    assert bad_mime.status == "unknown"

    # Oversized file rejected gracefully.
    too_big = extract_ocr_text_safe(b"\x89PNG" + b"\x00" * (11 * 1024 * 1024), "image/png")
    assert too_big.status == "unknown"
    assert "size limit" in too_big.note.lower()

    # Empty bytes rejected gracefully.
    empty_ocr = extract_ocr_text_safe(b"", "image/png")
    assert empty_ocr.status == "unknown"

    # Service with OCR failure + no text -> explicit unknown status.
    svc = PrivacyGuardianService()
    out = svc.analyze(
        PrivacyScanInput(
            task_id="pg-ocr-1",
            ocr_enabled=True,
            ocr_file_bytes=b"fake-pdf-bytes",
            ocr_content_type="application/pdf",
        )
    )
    assert out.status == "unknown"
    assert out.redaction.ocr_status == "unknown"
    assert out.risk_signal is None
    assert out.unknowns
