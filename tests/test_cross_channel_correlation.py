"""Unit and integration tests for enhanced AG-08 Cross-Channel Correlation (Part 3)."""

from __future__ import annotations

import pytest

from app.agents.cross_channel_correlation.schemas import CorrelationCandidate
from app.agents.cross_channel_correlation.service import CrossChannelCorrelationService
from app.agents.cross_channel_correlation.tools import (
    InMemoryCorrelationRepository,
    normalize_domain_etld1,
    normalize_sender,
)


def test_etld1_and_sender_normalization() -> None:
    assert normalize_domain_etld1("https://login.sub.evil-pay.com/auth") == "evil-pay.com"
    assert normalize_domain_etld1("www.portal.example.co.uk") == "example.co.uk"
    assert normalize_sender("Support <Help@Evil-Pay.com>") == "help@evil-pay.com"
    assert normalize_sender("@Giveaway_Helper") == "giveaway_helper"


def test_multi_channel_overlap_across_connectors_with_masked_phone() -> None:
    repo = InMemoryCorrelationRepository()
    repo.add_candidate(
        CorrelationCandidate(
            scan_id="scan_tg_1",
            user_id="user-1",
            channel="telegram",
            observed_at="2026-12-28T08:00:00Z",
            domains=["https://promo.scam-drop.com/claim"],
            senders=["@scam_drop_bot"],
            phones=["+1 415 555 0199"],
        )
    )
    repo.add_candidate(
        CorrelationCandidate(
            scan_id="scan_sms_1",
            user_id="user-1",
            channel="sms",
            observed_at="2026-12-28T10:00:00Z",
            domains=["scam-drop.com"],
            phones=["+1 (415) 555-0199"],
        )
    )
    repo.add_candidate(
        CorrelationCandidate(
            scan_id="scan_gmail_1",
            user_id="user-1",
            channel="gmail",
            observed_at="2026-12-28T12:00:00Z",
            senders=["Alert <@scam_drop_bot>"],
            file_hashes=["a" * 64],
        )
    )
    repo.add_candidate(
        CorrelationCandidate(
            scan_id="scan_ig_1",
            user_id="user-1",
            channel="instagram",
            observed_at="2026-12-28T13:00:00Z",
            domains=["https://www.scam-drop.com/bio"],
            file_hashes=["a" * 64],
        )
    )

    service = CrossChannelCorrelationService()
    out = service.analyze(user_id="user-1", task_id="corr_multi", repo=repo)

    assert out.status == "complete"
    assert set(out.matched_platforms) == {"gmail", "instagram", "sms", "telegram"}
    assert out.relationship_confidence is not None
    assert out.relationship_confidence <= 90.0
    assert len(out.supporting_evidence) >= 3

    phone_records = [r for r in out.shared_indicators if r.type == "phone"]
    assert len(phone_records) == 1
    assert "415" not in phone_records[0].masked_preview
    assert phone_records[0].masked_preview.endswith("0199")
    assert phone_records[0].occurrence_count == 2
    assert phone_records[0].first_seen == "2026-12-28T08:00:00Z"
    assert phone_records[0].last_seen == "2026-12-28T10:00:00Z"


def test_single_channel_non_correlation_when_cross_platform_required() -> None:
    service = CrossChannelCorrelationService()
    candidates = [
        CorrelationCandidate(
            scan_id="wa_1",
            user_id="user-1",
            channel="whatsapp",
            observed_at="2026-12-28T08:00:00Z",
            domains=["single-channel.test"],
        ),
        CorrelationCandidate(
            scan_id="wa_2",
            user_id="user-1",
            channel="whatsapp",
            observed_at="2026-12-28T09:00:00Z",
            domains=["single-channel.test"],
        ),
    ]

    out = service.analyze(
        user_id="user-1",
        task_id="corr_single",
        candidates=candidates,
        require_cross_platform=True,
    )
    assert out.status == "unknown"
    assert out.matched_platforms == []
    assert out.shared_indicators == []
    assert out.relationship_confidence is None


def test_cross_user_isolation_and_campaign_claim_guardrail() -> None:
    repo = InMemoryCorrelationRepository()
    repo.add_candidate(
        CorrelationCandidate(
            scan_id="u1_yt",
            user_id="user-a",
            channel="youtube",
            observed_at="2026-12-28T08:00:00Z",
            domains=["shared-domain.test"],
        )
    )
    repo.add_candidate(
        CorrelationCandidate(
            scan_id="u2_fb",
            user_id="user-b",
            channel="facebook",
            observed_at="2026-12-28T08:30:00Z",
            domains=["shared-domain.test"],
        )
    )

    service = CrossChannelCorrelationService()
    out_a = service.analyze(user_id="user-a", task_id="corr_iso", repo=repo)
    assert out_a.status == "unknown"
    assert out_a.matched_platforms == []

    with pytest.raises(PermissionError):
        repo.get_saved("user-a", requester_id="user-b")

    # Even with multi-channel overlap for one user, never assert a confirmed coordinated campaign.
    repo.add_candidate(
        CorrelationCandidate(
            scan_id="u1_outlook",
            user_id="user-a",
            channel="outlook",
            observed_at="2026-12-28T09:00:00Z",
            domains=["shared-domain.test"],
        )
    )
    out_a2 = service.analyze(user_id="user-a", task_id="corr_guard", repo=repo)
    assert out_a2.status == "complete"
    assert out_a2.relationship_label == "possible_relationship"
    assert "possible relationship" in out_a2.summary.lower()
    assert "never automatic" in out_a2.summary.lower()
    assert all(c.relationship_label == "possible_relationship" for c in out_a2.clusters)
