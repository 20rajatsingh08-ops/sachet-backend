"""Integration tests for Agent 8 (AG-08) LangGraph node, sparse history, and subgraph wiring."""

from __future__ import annotations

import asyncio
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[4]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

SAMPLE_SHA256 = "a" * 64


def test_sparse_history_and_isolated_scan_return_unknown() -> None:
    pytest.importorskip("pydantic")
    from app.agents.cross_channel_correlation import (
        CorrelationCandidate,
        InMemoryCorrelationRepository,
        run_cross_channel_correlation_agent,
    )
    from app.agents.orchestrator.schemas import OrchestratorState

    repo = InMemoryCorrelationRepository()
    sparse_state = OrchestratorState(
        task_id="cor-sparse-1",
        user_id="alice",
        modality="email",
        sanitized_payload="Visit https://unique-site.example",
    )
    sparse_finding = asyncio.run(run_cross_channel_correlation_agent(sparse_state, repo=repo))
    assert sparse_finding.status == "unknown"
    assert sparse_finding.risk_signal is None
    assert sparse_finding.confidence is None

    # Isolated scan with unrelated historical scan -> still unknown.
    repo.add_candidate(
        CorrelationCandidate(
            scan_id="other-1",
            user_id="alice",
            channel="sms",
            observed_at=datetime.now(timezone.utc).isoformat(),
            domains=["completely-different.example"],
        )
    )
    iso_finding = asyncio.run(run_cross_channel_correlation_agent(sparse_state, repo=repo))
    assert iso_finding.status == "unknown"
    assert iso_finding.risk_signal is None


def test_cross_channel_domain_and_hash_overlap_plus_comms_wiring() -> None:
    pytest.importorskip("pydantic")
    from app.agents.cross_channel_correlation import (
        POSSIBLE_RELATIONSHIP_NOTE,
        CorrelationCandidate,
        CrossChannelCorrelationAgent,
        InMemoryCorrelationRepository,
        run_cross_channel_correlation_agent,
    )
    from app.agents.orchestrator.schemas import (
        AgentFinding,
        EvidenceItem,
        OrchestratorState,
    )
    from app.workflows.comms_scan import run_comms_scan_workflow

    now = datetime.now(timezone.utc)
    repo = InMemoryCorrelationRepository()
    repo.add_candidate(
        CorrelationCandidate(
            scan_id="prior-sms-1",
            user_id="alice",
            channel="sms",
            observed_at=(now - timedelta(hours=2)).isoformat(),
            domains=["drop-kit.example"],
            file_hashes=[SAMPLE_SHA256],
        )
    )

    state = OrchestratorState(
        task_id="cor-email-2",
        user_id="alice",
        modality="email",
        sanitized_payload="Please review attached invoice from drop-kit.example",
        findings=[
            AgentFinding(
                agent_code="AG-07",
                status="complete",
                evidence_citations=[
                    EvidenceItem(
                        id="ev-hash-1",
                        label="Attachment hash",
                        detail=f"sha256={SAMPLE_SHA256}",
                        severity="high",
                        source="AG-07",
                    )
                ],
                summary="Extracted attachment hash.",
            )
        ],
    )

    finding = asyncio.run(run_cross_channel_correlation_agent(state, repo=repo))
    assert finding.agent_code == "AG-08"
    assert finding.status == "complete"
    assert finding.confidence is not None and finding.confidence <= 90.0
    assert POSSIBLE_RELATIONSHIP_NOTE in finding.limitations
    assert len(repo.get_saved("alice", requester_id="alice")) >= 2

    # Plug directly into comms_scan subgraph.
    comms_state = OrchestratorState(
        task_id="cor-wf-3",
        user_id="alice",
        modality="email",
        sanitized_payload="URGENT check drop-kit.example now",
    )
    report, updated = asyncio.run(
        run_comms_scan_workflow(
            comms_state,
            agents={"agent_8_cross_channel_correlation": CrossChannelCorrelationAgent(repo=repo)},
        )
    )
    assert updated.agent_statuses["AG-08"] == "complete"
    assert POSSIBLE_RELATIONSHIP_NOTE in report.limitations
