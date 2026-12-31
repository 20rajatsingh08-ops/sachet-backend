"""Unit tests for Agent 10 (Explanation & Recommendation): citations, unknowns, and alternatives."""

from __future__ import annotations

import re
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[4]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

HEX_COLOR_RE = re.compile(r"#[0-9a-fA-F]{3,8}\b")


def test_invalid_citation_stripping_and_separated_sections() -> None:
    pytest.importorskip("pydantic")
    from app.agents.explanation import (
        REPORT_STYLE_TOKENS,
        EvidenceCitation,
        ExplanationInput,
        ExplanationService,
    )
    from app.agents.orchestrator.schemas import AgentFinding, EvidenceItem, RiskSummary

    f_high = AgentFinding(
        agent_code="AG-02",
        status="complete",
        risk_signal=82.0,
        confidence=88.0,
        evidence_citations=[
            EvidenceItem(
                id="ev-real-1",
                label="Homoglyph domain",
                detail="micros0ft.com mimics microsoft.com",
                severity="high",
                source="AG-02",
                reliability="A",
            ),
            EvidenceItem(
                id="ev-cue-2",
                label="Suspicious TLD",
                detail="Uses uncommon .xyz TLD",
                severity="medium",
                source="AG-02",
                reliability="C",
            ),
        ],
        summary="Lookalike detected.",
    )
    f_unk = AgentFinding(
        agent_code="AG-11",
        status="unknown",
        risk_signal=None,
        confidence=None,
        unknowns=["Threat-intel feed rate-limited (429)."],
        summary="Intel unavailable.",
    )

    candidates = [
        EvidenceCitation(source_agent="AG-02", finding_id="ev-real-1", excerpt="Real ref", verified=False),
        EvidenceCitation(source_agent="AG-11", finding_id="ioc-999", excerpt="Real IOC", verified=False),
        EvidenceCitation(source_agent="AG-02", finding_id="hallucinated-777", excerpt="Fake!", verified=False),
    ]

    svc = ExplanationService()
    out = svc.build_report(
        ExplanationInput(
            task_id="exp-1",
            modality="url",
            agent_findings=[f_high, f_unk],
            risk_assessment=RiskSummary(
                risk_level="critical",
                experimental_score=82.0,
                confidence_percent=74.0,
                confidence_band="moderate",
                trust_status="evidence-only",
            ),
            claimed_brand_or_topic="Microsoft",
            threat_indicator_ids=["ioc-999"],
        ),
        candidate_citations=candidates,
    )

    assert out.status == "complete"
    assert len(out.confirmed_findings) == 1
    assert len(out.indicators) == 1
    assert any("rate-limited" in u for u in out.unknowns)
    assert {c.finding_id for c in out.citations} == {"ev-real-1", "ioc-999"}
    assert out.dropped_unverified_citations == ["hallucinated-777"]
    assert all(c.verified is True for c in out.citations)
    assert any("microsoft.com" in alt.official_url for alt in out.safer_alternatives)

    # Zero hardcoded hex colors in tokens or package files.
    assert all(val.startswith("var(--") for val in REPORT_STYLE_TOKENS.values())
    pkg_dir = ROOT / "app/agents/explanation"
    for py_file in pkg_dir.glob("*.py"):
        assert HEX_COLOR_RE.search(py_file.read_text(encoding="utf-8")) is None


def test_missing_evidence_unknown_and_ai_alternatives() -> None:
    pytest.importorskip("pydantic")
    from app.agents.explanation import ExplanationInput, ExplanationService

    svc = ExplanationService()
    empty = svc.build_report(ExplanationInput(task_id="exp-empty", modality="ai_prompt"))
    assert empty.status == "unknown"
    assert empty.citations == []
    assert empty.unknowns
    assert any("local open-weight" in alt.name.lower() for alt in empty.safer_alternatives)
    assert all("https alone" in alt.limitations.lower() or "100%" in alt.limitations.lower() for alt in empty.safer_alternatives)
