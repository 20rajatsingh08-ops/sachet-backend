"""Unit tests for Agent 9 (Risk Assessment): R formula math, dedupe, unknowns, and confidence."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[4]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


def test_experimental_risk_formula_math_and_partial_renormalization() -> None:
    pytest.importorskip("pydantic")
    from app.agents.risk_assessment import ComponentScores, compute_experimental_risk

    # Exact formula: R = 0.30T + 0.25B + 0.20I + 0.15C + 0.10S
    full = ComponentScores(T=100, B=80, I=50, C=40, S=20)
    score, meta = compute_experimental_risk(full)
    assert score == pytest.approx(0.30 * 100 + 0.25 * 80 + 0.20 * 50 + 0.15 * 40 + 0.10 * 20)
    assert meta.status == "uncalibrated_hypothesis"
    assert meta.benchmark_validated is False
    assert meta.active_weight_sum == pytest.approx(1.0)

    # Partial components re-normalize over active weights (NO zero-filling missing agents).
    partial = ComponentScores(T=80, I=80)
    partial_score, partial_meta = compute_experimental_risk(partial)
    assert partial_score == pytest.approx(80.0)
    assert partial_meta.active_weight_sum == pytest.approx(0.50)

    # All-None returns None (insufficient_data).
    empty_score, empty_meta = compute_experimental_risk(ComponentScores())
    assert empty_score is None
    assert empty_meta.active_weight_sum == 0.0


def test_canonical_deduplication_and_reliability_decay() -> None:
    pytest.importorskip("pydantic")
    from app.agents.orchestrator.schemas import EvidenceItem
    from app.agents.risk_assessment import (
        adjust_evidence_score,
        canonicalize_indicator_key,
        deduplicate_evidence_items,
    )

    k1 = canonicalize_indicator_key("HTTPS://Evil.Example/login/?utm_source=mail&a=1")
    k2 = canonicalize_indicator_key("https://evil.example/login?a=1&utm_campaign=phish")
    assert k1 == k2

    e1 = EvidenceItem(
        id="e1",
        label="Phishing URL match",
        detail="Hit on https://evil.example/login/?utm_source=x",
        severity="high",
        source="AG-11",
        reliability="C",
    )
    e2 = EvidenceItem(
        id="e2",
        label="phishing url match",
        detail="Hit on https://EVIL.EXAMPLE/login",
        severity="high",
        source="AG-02",
        reliability="A",
    )
    e3 = EvidenceItem(
        id="e3",
        label="Unique header mismatch",
        detail="Reply-To mismatch observed",
        severity="medium",
        source="AG-01",
        reliability="B",
    )
    deduped, dropped = deduplicate_evidence_items([e1, e2, e3])
    assert len(deduped) == 2
    assert dropped == 1
    assert any(item.id == "e2" and item.reliability == "A" for item in deduped)

    fresh_a = adjust_evidence_score(80.0, reliability_grade="A", age_days=2)
    stale_c = adjust_evidence_score(80.0, reliability_grade="C", age_days=120)
    assert fresh_a == 80.0
    assert stale_c < fresh_a * 0.35


def test_insufficient_data_and_score_vs_confidence_separation() -> None:
    pytest.importorskip("pydantic")
    from app.agents.orchestrator.schemas import AgentFinding
    from app.agents.risk_assessment import ComponentScores, RiskAssessmentService

    svc = RiskAssessmentService()

    # All-unknown agents -> insufficient_data, risk_score=None, confidence=0.0.
    unknown_finding = AgentFinding(
        agent_code="AG-11",
        status="unknown",
        risk_signal=None,
        confidence=None,
        unknowns=["Threat feed unreachable."],
        summary="Unknown intel state.",
    )
    insufficient = svc.assess([unknown_finding])
    assert insufficient.risk_level == "insufficient_data"
    assert insufficient.risk_score is None
    assert insufficient.confidence.score == 0.0
    assert insufficient.confidence.band == "unverified"
    assert insufficient.calibration.status == "uncalibrated_hypothesis"

    # High risk with low coverage + disagreement + unknown/stale penalties -> high risk, lower confidence.
    divergent = svc.assess(
        [unknown_finding],
        components=ComponentScores(T=95.0, B=10.0),
        stale_hit_count=2,
    )
    assert divergent.risk_level in {"medium", "high"}
    assert divergent.risk_score is not None and divergent.risk_score >= 55.0
    assert divergent.confidence.score < 50.0

    # Low risk with full coverage + strong agreement -> low risk, high confidence.
    agreeing_low = svc.assess(
        [],
        components=ComponentScores(T=10.0, B=12.0, I=10.0, C=8.0, S=10.0),
    )
    assert agreeing_low.risk_level == "low"
    assert agreeing_low.confidence.band == "high"
    assert agreeing_low.confidence.score > divergent.confidence.score
