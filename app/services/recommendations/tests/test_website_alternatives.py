"""Tests for Website Alternative Recommendation Flow (Step 2 of 4)."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[4]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


def test_suspicious_lookalike_https_phish_returns_official_alternative() -> None:
    pytest.importorskip("pydantic")
    from app.agents.orchestrator.schemas import EvidenceItem
    from app.agents.url_intelligence.schemas import (
        UrlBehaviorIndicators,
        UrlFindingOutput,
    )
    from app.services.recommendations import (
        HTTPS_NOT_TRUST_NOTE,
        recommend_website_alternatives,
    )

    url_out = UrlFindingOutput(
        status="complete",
        normalized_url="https://micros0ft-login.xyz/auth",
        registered_domain="micros0ft-login.xyz",
        risk_signal=85.0,
        confidence=88.0,
        evidence_citations=[
            EvidenceItem(
                id="ev-1",
                label="Lookalike domain",
                detail="Mimics Microsoft login portal",
                severity="high",
                source="AG-02",
                reliability="A",
            )
        ],
        behavior=UrlBehaviorIndicators(uses_https=True, has_suspicious_tld=True),
        summary="Lookalike HTTPS phishing page.",
    )

    result, comparison = recommend_website_alternatives(
        task_id="web-alt-1",
        normalized_url=url_out.normalized_url,
        url_output=url_out,
        page_title="Microsoft Account Sign In",
    )

    assert result.category == "productivity"
    assert result.https_alone_is_not_trust_proof is True
    assert HTTPS_NOT_TRUST_NOTE in result.limitations
    assert comparison.uses_https is True
    assert comparison.https_alone_is_not_proof is True
    assert comparison.suspicious_indicator_count == 1
    assert any("account.microsoft.com" in alt.official_url for alt in result.website_alternatives)
    assert any("https" in u.lower() for u in result.unknowns)


def test_unknown_purpose_does_not_guess_unrelated_sites() -> None:
    pytest.importorskip("pydantic")
    from app.services.recommendations import recommend_website_alternatives

    result, comparison = recommend_website_alternatives(
        task_id="web-alt-unk",
        normalized_url="https://random-obscure-portal-9912.example/",
    )

    assert result.category == "general_unknown"
    assert comparison.purpose == "general_unknown"
    assert result.website_alternatives == []
    assert result.ai_alternatives == []
    assert any("could not be reliably determined" in u.lower() for u in result.unknowns)


def test_code_hosting_ranking_and_ai_chat_routing() -> None:
    pytest.importorskip("pydantic")
    from app.services.recommendations import recommend_website_alternatives

    code_res, _ = recommend_website_alternatives(
        task_id="web-alt-code",
        normalized_url="https://githbu.com/login",
    )
    assert code_res.category == "code_hosting"
    assert code_res.website_alternatives[0].name == "GitHub"

    ai_res, _ = recommend_website_alternatives(
        task_id="web-alt-ai",
        normalized_url="https://free-chatgpt-wrapper.example/",
    )
    assert ai_res.category == "ai_chat"
    assert ai_res.ai_alternatives
    assert all(a.never_100_percent_safe is True for a in ai_res.ai_alternatives)
