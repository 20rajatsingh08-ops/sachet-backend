"""Unit tests for Recommendation Engine schemas, registry allowlists, and guardrails."""

from __future__ import annotations

import re
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[4]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

HEX_COLOR_RE = re.compile(r"#[0-9a-fA-F]{3,8}\b")


def test_registry_entries_pass_allowlist_and_guardrails() -> None:
    pytest.importorskip("pydantic")
    from app.services.recommendations import (
        AI_ALTERNATIVES_REGISTRY,
        REGISTRY_LAST_REVIEWED_AT,
        WEBSITE_ALTERNATIVES_REGISTRY,
        RecommendationResult,
        enforce_recommendation_guardrails,
        verify_official_url,
    )

    assert REGISTRY_LAST_REVIEWED_AT
    for category, options in WEBSITE_ALTERNATIVES_REGISTRY.items():
        assert options, f"Empty registry for {category}"
        for opt in options:
            verify_official_url(opt.official_url)
            assert opt.evidence and opt.evidence[0].retrieved_at == REGISTRY_LAST_REVIEWED_AT

    for ai_opt in AI_ALTERNATIVES_REGISTRY:
        verify_official_url(ai_opt.official_policy_url)
        assert ai_opt.never_100_percent_safe is True
        assert ai_opt.retrieved_at == REGISTRY_LAST_REVIEWED_AT

    result = RecommendationResult(
        task_id="rec-test-1",
        category="code_hosting",
        website_alternatives=list(WEBSITE_ALTERNATIVES_REGISTRY["code_hosting"]),
        ai_alternatives=list(AI_ALTERNATIVES_REGISTRY),
        redacted_handoff_ready=True,
    )
    checked = enforce_recommendation_guardrails(result)
    assert checked.https_alone_is_not_trust_proof is True
    assert checked.no_ai_platform_is_100_percent_safe is True

    # Zero hardcoded hex colors in recommendations package.
    pkg_dir = ROOT / "app/services/recommendations"
    for py_file in pkg_dir.glob("*.py"):
        assert HEX_COLOR_RE.search(py_file.read_text(encoding="utf-8")) is None


def test_allowlist_verifier_rejects_lookalikes_http_and_unverified_domains() -> None:
    pytest.importorskip("pydantic")
    from app.services.recommendations import (
        AllowlistViolationError,
        RecommendationResult,
        WebsiteAlternativeOption,
        enforce_recommendation_guardrails,
        filter_verified_website_alternatives,
        verify_official_url,
    )

    for bad in (
        "http://github.com/",  # non-HTTPS
        "https://githbu.com/",  # lookalike / unverified
        "https://github.com@evil.example/",  # @ userinfo trick
        "https://xn--pple-43d.com/",  # punycode
        "https://127.0.0.1/",  # IP literal
    ):
        with pytest.raises(AllowlistViolationError):
            verify_official_url(bad)

    bad_opt = WebsiteAlternativeOption(
        name="Fake GitHub",
        official_url="https://githbu.com/",
        purpose_match="code_hosting",
        reputation_summary="Lookalike site",
        privacy_summary="Unknown",
        tradeoffs="Unsafe",
    )
    good_opt = WebsiteAlternativeOption(
        name="GitHub",
        official_url="https://github.com/",
        purpose_match="code_hosting",
        reputation_summary="Official code host",
        privacy_summary="Standard enterprise/private controls",
        tradeoffs="Review org settings",
    )

    filtered = filter_verified_website_alternatives([bad_opt, good_opt])
    assert len(filtered) == 1 and filtered[0].name == "GitHub"

    with pytest.raises(AllowlistViolationError):
        enforce_recommendation_guardrails(
            RecommendationResult(
                category="code_hosting",
                website_alternatives=[bad_opt],
            )
        )
