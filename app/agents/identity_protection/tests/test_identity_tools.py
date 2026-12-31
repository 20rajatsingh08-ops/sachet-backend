"""Unit tests for Agent 3 (Digital Identity Protection) Phase 1 tools and service."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[4]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


def test_lookalike_homoglyph_typosquat_and_tld_swap() -> None:
    pytest.importorskip("pydantic")
    from app.agents.identity_protection import (
        compare_against_allowlist,
        jaro_winkler_similarity,
        levenshtein_distance,
    )

    assert levenshtein_distance("github", "githbu") == 2
    assert jaro_winkler_similarity("microsoft", "microsft") > 0.90

    # Homoglyph: digit 0 substituting 'o'.
    homo = compare_against_allowlist("micros0ft.com")
    assert homo[0].claimed_domain == "microsoft.com"
    assert homo[0].match_kind == "homoglyph"
    assert homo[0].homoglyph_detected is True

    # Cyrillic 'а' homoglyph.
    cyr = compare_against_allowlist("\u0430pple.com")
    assert cyr[0].claimed_domain == "apple.com"
    assert cyr[0].match_kind == "homoglyph"

    # TLD swap.
    tld = compare_against_allowlist("paypal.xyz")
    assert tld[0].claimed_domain == "paypal.com"
    assert tld[0].tld_swap is True
    assert tld[0].match_kind == "tld_swap"

    # Typosquat.
    typo = compare_against_allowlist("githbu.com")
    assert typo[0].claimed_domain == "github.com"
    assert typo[0].match_kind == "typosquat"

    # Exact official domain.
    exact = compare_against_allowlist("login.microsoft.com")
    assert exact[0].match_kind == "exact_match"


def test_display_name_spoof_reply_to_mismatch_and_freemail() -> None:
    pytest.importorskip("pydantic")
    from app.agents.identity_protection import (
        IdentityCheckInput,
        IdentityProtectionService,
    )

    svc = IdentityProtectionService()
    out = svc.analyze(
        IdentityCheckInput(
            claimed_org="Microsoft Support",
            display_name="Microsoft Security Desk",
            sender_email="helpdesk@gmail.com",
            reply_to_domain="attacker.xyz",
            include_dns_rdap=False,
        )
    )
    assert out.status == "complete"
    types = {m.mismatch_type for m in out.mismatches}
    assert "sender_reply_to_mismatch" in types
    assert "free_mail_org_impersonation" in types
    assert out.risk_signal is not None and out.risk_signal >= 70.0
    assert any(ev.reliability == "A" for ev in out.evidence_citations)


def test_rdap_dns_fallback_and_anonymity_refusal() -> None:
    pytest.importorskip("pydantic")
    from app.agents.identity_protection import (
        ANONYMITY_REFUSAL_NOTE,
        IdentityCheckInput,
        IdentityProtectionService,
        verify_domain_dns_rdap,
    )

    meta = verify_domain_dns_rdap("nonexistent.invalid", timeout_seconds=0.5)
    assert meta.dns_status == "unknown"
    assert meta.rdap_status == "unknown"

    svc = IdentityProtectionService()
    refused = svc.analyze(
        IdentityCheckInput(
            display_name="Anonymous Whistleblower",
            deanonymization_requested=True,
        )
    )
    assert refused.status == "skipped"
    assert refused.anonymity_refused is True
    assert refused.risk_signal is None
    assert refused.confidence is None
    assert ANONYMITY_REFUSAL_NOTE in refused.limitations

    refused_phrase = svc.analyze(
        IdentityCheckInput(
            claimed_org="Please dox and unmask anonymous sender",
        )
    )
    assert refused_phrase.anonymity_refused is True
    assert refused_phrase.status == "skipped"

    empty = svc.analyze(IdentityCheckInput(include_dns_rdap=False))
    assert empty.status == "unknown"
    assert empty.risk_signal is None
