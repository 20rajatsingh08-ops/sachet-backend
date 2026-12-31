"""Unit tests for Agent 8 (Cross-Channel Correlation) graph linking, tenant isolation, and decay."""

from __future__ import annotations

import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[4]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


def test_multi_scan_cross_channel_linking_and_possible_relationship() -> None:
    pytest.importorskip("pydantic")
    from app.agents.cross_channel_correlation import (
        MAX_EDGE_CONFIDENCE,
        POSSIBLE_RELATIONSHIP_NOTE,
        CorrelationCandidate,
        CrossChannelCorrelationService,
        InMemoryCorrelationRepository,
    )

    now = datetime(2026, 12, 27, 12, 0, tzinfo=timezone.utc)
    repo = InMemoryCorrelationRepository()
    repo.add_candidate(
        CorrelationCandidate(
            scan_id="scan-email-1",
            user_id="alice",
            channel="email",
            observed_at=(now - timedelta(hours=3)).isoformat(),
            domains=["phish-drop.example"],
            senders=["alerts@phish-drop.example"],
            phones=["+1 (555) 234-5678"],
        )
    )
    repo.add_candidate(
        CorrelationCandidate(
            scan_id="scan-sms-2",
            user_id="alice",
            channel="sms",
            observed_at=(now - timedelta(hours=1)).isoformat(),
            domains=["PHISH-DROP.EXAMPLE"],
            phones=["15552345678"],
        )
    )
    # Unrelated user scan sharing same domain MUST NEVER be linked!
    repo.add_candidate(
        CorrelationCandidate(
            scan_id="scan-bob-3",
            user_id="bob",
            channel="email",
            observed_at=now.isoformat(),
            domains=["phish-drop.example"],
        )
    )

    svc = CrossChannelCorrelationService()
    out = svc.analyze(user_id="alice", task_id="cor-1", repo=repo)

    assert out.status == "complete"
    assert out.relationship_label == "possible_relationship"
    assert "coordinated_campaign" not in out.summary.lower()
    assert POSSIBLE_RELATIONSHIP_NOTE in out.limitations
    assert len(out.clusters) == 1
    assert out.clusters[0].scan_ids == ["scan-email-1", "scan-sms-2"]
    assert "scan-bob-3" not in out.clusters[0].scan_ids
    assert all(e.confidence <= MAX_EDGE_CONFIDENCE for e in out.edges)
    rel_types = {e.relation_type for e in out.edges}
    assert {"shared_domain", "shared_phone"} <= rel_types

    # Saved correlations enforce tenant isolation.
    saved = repo.get_saved("alice", requester_id="alice")
    assert len(saved) >= 2
    with pytest.raises(PermissionError):
        repo.get_saved("alice", requester_id="bob")


def test_timestamp_window_decay_and_noisy_link_pruning() -> None:
    pytest.importorskip("pydantic")
    from app.agents.cross_channel_correlation import (
        CorrelationCandidate,
        CrossChannelCorrelationService,
        time_window_decay,
    )

    assert time_window_decay(2.0) == 1.0
    assert 0.5 < time_window_decay(48.0) < 1.0
    assert 0.2 <= time_window_decay(140.0) < 0.72
    assert time_window_decay(400.0, max_window_hours=168.0) == 0.0

    now = datetime(2026, 12, 27, 12, 0, tzinfo=timezone.utc)
    svc = CrossChannelCorrelationService()
    out = svc.analyze(
        user_id="alice",
        task_id="cor-old",
        candidates=[
            CorrelationCandidate(
                scan_id="old-1",
                user_id="alice",
                channel="email",
                observed_at=(now - timedelta(days=30)).isoformat(),
                domains=["shared.example"],
            ),
            CorrelationCandidate(
                scan_id="new-2",
                user_id="alice",
                channel="sms",
                observed_at=now.isoformat(),
                domains=["shared.example"],
            ),
        ],
        max_time_window_hours=168.0,
    )
    assert out.status == "unknown"
    assert out.edges == []
    assert out.risk_signal is None
    assert out.confidence is None
