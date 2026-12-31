"""Unit tests for Agent 2 (Communication Threat Detection) Phase 1 tools and service."""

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


def test_email_phishing_cues_attachments_and_auth_evidence_only() -> None:
    pytest.importorskip("pydantic")
    from app.agents.communication_threat import (
        AUTH_EVIDENCE_ONLY_NOTE,
        CommunicationInput,
        CommunicationThreatService,
    )

    secret = "sk-live-1234567890abcdefghijklmnop"
    svc = CommunicationThreatService()
    out = svc.analyze(
        CommunicationInput(
            channel="email",
            sender="billing@vendor-corp.example",
            reply_to="cashout@evil-drop.example",
            subject="URGENT: Final notice - overdue invoice",
            body=(
                "Please act now, verify your password, and share your OTP. "
                f"Also keep API key {secret} ready. "
                "Link: https://bit.ly/3phish?token=secret999"
            ),
            # Even when SPF/DKIM/DMARC all PASS, lure risk MUST stay high (evidence only!).
            headers={"Authentication-Results": "mx.example; spf=pass dkim=pass dmarc=pass"},
            attachments_meta=["invoice.pdf.exe"],
        )
    )

    assert out.agent_code == "AG-01"
    assert out.status == "complete"
    assert out.auth_signal.spf == "pass"
    assert out.auth_signal.dkim == "pass"
    assert out.auth_signal.dmarc == "pass"
    assert out.auth_signal.treated_as_evidence_only is True
    assert AUTH_EVIDENCE_ONLY_NOTE in out.limitations
    assert out.risk_signal is not None and out.risk_signal >= 80.0

    cats = {c.category for c in out.cues}
    assert {"urgency", "credential_lure", "payment_scam", "reply_to_mismatch", "attachment_risk"} <= cats

    # Secret must be masked everywhere in serialized output.
    serialized = json.dumps(out.model_dump())
    assert secret not in serialized
    assert "secret999" not in serialized
    assert out.masked_token_count >= 1

    # URL extracted cleanly, defanged, shortener flagged.
    assert len(out.extracted_urls) == 1
    assert out.extracted_urls[0].is_shortener is True
    assert out.extracted_urls[0].raw_defanged.startswith("hxxps://")


def test_sms_payment_scam_and_empty_unknown() -> None:
    pytest.importorskip("pydantic")
    from app.agents.communication_threat import (
        CommunicationInput,
        CommunicationThreatService,
        extract_urls_safe,
        parse_auth_headers,
    )

    svc = CommunicationThreatService()
    sms_out = svc.analyze(
        CommunicationInput(
            channel="sms",
            body="URGENT parcel customs fee! Send UPI or Google Play card immediately: https://\u0430pple.com/pay",
        )
    )
    assert sms_out.agent_code == "AG-03"
    assert sms_out.status == "complete"
    assert sms_out.risk_signal is not None and sms_out.risk_signal >= 70.0
    assert any(u.has_punycode for u in sms_out.extracted_urls)
    assert any("stir/shaken" in u.lower() for u in sms_out.unknowns)

    # Empty message -> explicit unknown (never safe).
    empty_out = svc.analyze(CommunicationInput(channel="chat", body=""))
    assert empty_out.status == "unknown"
    assert empty_out.risk_signal is None
    assert empty_out.confidence is None

    # Failed auth headers parsed cleanly.
    failed_auth = parse_auth_headers(
        {
            "Received-SPF": "softfail (domain does not designate sender)",
            "Authentication-Results": "mx; dkim=fail dmarc=fail",
        }
    )
    assert failed_auth.spf == "softfail"
    assert failed_auth.dkim == "fail"
    assert failed_auth.dmarc == "fail"
    assert failed_auth.treated_as_evidence_only is True

    # Private/local links extracted safely without performing any network fetch.
    links = extract_urls_safe("Check http://169.254.169.254/latest/meta-data/ and http://127.0.0.1:8000")
    assert len(links) == 2
    assert all(link.has_ip_literal for link in links)

    # Zero hardcoded hex colors in package files.
    pkg_dir = ROOT / "app/agents/communication_threat"
    for py_file in pkg_dir.glob("*.py"):
        assert HEX_COLOR_RE.search(py_file.read_text(encoding="utf-8")) is None
