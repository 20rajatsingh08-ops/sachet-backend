"""Tests for Website, Comms, and Media LangGraph subgraphs."""

from __future__ import annotations

import asyncio
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[3]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


def test_workflow_topologies_and_required_slots() -> None:
    pytest.importorskip("pydantic")
    from app.workflows import (
        COMMS_WORKFLOW_SPEC,
        MEDIA_WORKFLOW_SPEC,
        WEBSITE_WORKFLOW_SPEC,
    )

    assert WEBSITE_WORKFLOW_SPEC.parallel_slots == ("agent_1_url_intel", "agent_7_threat_intel")
    assert WEBSITE_WORKFLOW_SPEC.sequential_slots == (
        "deduplicate_evidence",
        "agent_9_risk_assessment",
        "agent_10_explanation",
    )
    assert ("START", "agent_1_url_intel") in WEBSITE_WORKFLOW_SPEC.edges
    assert ("START", "agent_7_threat_intel") in WEBSITE_WORKFLOW_SPEC.edges
    assert ("agent_9_risk_assessment", "agent_10_explanation") in WEBSITE_WORKFLOW_SPEC.edges
    assert ("agent_10_explanation", "END") in WEBSITE_WORKFLOW_SPEC.edges

    assert set(COMMS_WORKFLOW_SPEC.parallel_slots) == {
        "agent_2_comms_threat",
        "agent_3_identity_protection",
        "agent_7_threat_intel",
        "agent_8_cross_channel_correlation",
    }
    for slot in COMMS_WORKFLOW_SPEC.parallel_slots:
        assert (slot, "deduplicate_evidence") in COMMS_WORKFLOW_SPEC.edges

    assert MEDIA_WORKFLOW_SPEC.parallel_slots == ("agent_4_media_authenticity",)
    assert ("agent_4_media_authenticity", "deduplicate_evidence") in MEDIA_WORKFLOW_SPEC.edges


def test_evidence_deduplication_keeps_highest_reliability() -> None:
    pytest.importorskip("pydantic")
    from app.agents.orchestrator.schemas import EvidenceItem
    from app.workflows.contracts import deduplicate_evidence

    low_rel = EvidenceItem(
        id="ev-1",
        label="Lookalike domain match",
        detail="Weak source",
        severity="high",
        source="AG-11",
        reliability="C",
    )
    high_rel = EvidenceItem(
        id="ev-2",
        label="lookalike domain match",
        detail="Authoritative feed",
        severity="high",
        source="AG-11",
        reliability="A",
    )
    unique = EvidenceItem(
        id="ev-3",
        label="Redirect hop anomaly",
        detail="3 cross-domain redirects",
        severity="medium",
        source="AG-02",
        reliability="B",
    )

    deduped = deduplicate_evidence([low_rel, high_rel, unique])
    assert len(deduped) == 2
    assert any(item.id == "ev-2" and item.reliability == "A" for item in deduped)
    assert any(item.id == "ev-3" for item in deduped)


def test_website_and_comms_subgraphs_dedupe_and_support_pluggable_agents() -> None:
    pytest.importorskip("pydantic")
    from app.agents.orchestrator.schemas import AgentFinding, EvidenceItem, OrchestratorState
    from app.workflows import (
        CallableAgentAdapter,
        run_comms_scan_workflow,
        run_website_scan_workflow,
    )

    async def custom_url_agent(state: OrchestratorState) -> AgentFinding:
        return AgentFinding(
            agent_code="AG-02",
            status="complete",
            risk_signal=75.0,
            confidence=88.0,
            evidence_citations=[
                EvidenceItem(
                    id=f"dup-a-{state.task_id}",
                    label="Known phishing kit",
                    detail="Low reliability hit",
                    severity="high",
                    source="AG-11",
                    reliability="C",
                )
            ],
            summary="Pluggable URL specialist hit.",
        )

    async def custom_intel_agent(state: OrchestratorState) -> AgentFinding:
        return AgentFinding(
            agent_code="AG-11",
            status="complete",
            risk_signal=85.0,
            confidence=92.0,
            evidence_citations=[
                EvidenceItem(
                    id=f"dup-b-{state.task_id}",
                    label="Known phishing kit",
                    detail="High reliability hit",
                    severity="high",
                    source="AG-11",
                    reliability="A",
                )
            ],
            summary="Pluggable intel specialist hit.",
        )

    web_state = OrchestratorState(
        task_id="web-wf-1",
        user_id="user-1",
        modality="url",
        sanitized_payload="https://suspicious.example/login",
    )
    web_report, updated_web = asyncio.run(
        run_website_scan_workflow(
            web_state,
            agents={
                "agent_1_url_intel": CallableAgentAdapter("AG-02", custom_url_agent),
                "agent_7_threat_intel": CallableAgentAdapter("AG-11", custom_intel_agent),
            },
        )
    )
    assert len(web_report.evidence_citations) == 1
    assert web_report.evidence_citations[0].reliability == "A"
    assert web_report.risk_summary.risk_level == "critical"
    assert updated_web.agent_statuses["AG-12"] == "complete"

    comms_state = OrchestratorState(
        task_id="comms-wf-1",
        user_id="user-1",
        modality="email",
        sanitized_payload="URGENT verify OTP with [CREDENTIAL_REDACTED]",
    )
    comms_report, updated_comms = asyncio.run(run_comms_scan_workflow(comms_state))
    assert set(updated_comms.agent_statuses.keys()) >= {"AG-01", "AG-09", "AG-11", "AG-08", "AG-12"}
    assert comms_report.risk_summary.risk_level == "high"
    assert comms_report.unknowns


def test_media_subgraph_stage_hooks_and_uncertainty_preservation() -> None:
    pytest.importorskip("pydantic")
    from app.agents.orchestrator.schemas import OrchestratorState
    from app.workflows import MEDIA_UNCERTAINTY_LIMITATION, run_media_scan_workflow

    stages: list[tuple[str, int]] = []
    media_state = OrchestratorState(
        task_id="media-wf-1",
        user_id="user-1",
        modality="media",
        sanitized_payload="uploaded_clip.mp4",
    )
    report, updated = asyncio.run(
        run_media_scan_workflow(
            media_state,
            on_stage=lambda stage, pct, _msg: stages.append((stage, pct)),
        )
    )
    assert [s for s, _ in stages] == [
        "intake",
        "metadata_check",
        "uncertainty_calibration",
        "complete",
    ]
    assert stages[-1][1] == 100
    assert report.risk_summary.risk_level == "unknown"
    assert MEDIA_UNCERTAINTY_LIMITATION in report.limitations
    assert updated.agent_statuses["AG-04"] == "unknown"
    assert updated.agent_statuses["AG-12"] == "complete"
