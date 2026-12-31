"""End-to-end tests for Agent 3 (AG-09) LangGraph node, allowlist, ambiguity, and guardrails."""

from __future__ import annotations

import asyncio
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[4]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


def test_legitimate_org_and_lookalike_impersonation() -> None:
    pytest.importorskip("pydantic")
    from app.agents.identity_protection import (
        IdentityProtectionAgent,
        run_identity_protection_agent,
    )
    from app.agents.orchestrator.schemas import OrchestratorState
    from app.workflows.comms_scan import run_comms_scan_workflow

    legit = OrchestratorState(
        task_id="id-legit-1",
        user_id="alice",
        modality="email",
        sanitized_payload="From: Microsoft Security <no-reply@microsoft.com>\nSubject: Alert",
        metadata={"claimed_org": "Microsoft"},
    )
    legit_finding = asyncio.run(run_identity_protection_agent(legit))
    assert legit_finding.status == "complete"
    assert legit_finding.risk_signal is not None and legit_finding.risk_signal < 20.0
    assert legit_finding.evidence_citations == []

    spoof = OrchestratorState(
        task_id="id-spoof-1",
        user_id="alice",
        modality="email",
        sanitized_payload=(
            "From: Microsoft Billing <billing@micros0ft.com>\n"
            "Reply-To: collect@evil-drop.xyz\n"
            "Subject: Urgent invoice"
        ),
        metadata={"claimed_org": "Microsoft"},
    )
    spoof_finding = asyncio.run(run_identity_protection_agent(spoof))
    assert spoof_finding.status == "complete"
    assert spoof_finding.risk_signal is not None and spoof_finding.risk_signal >= 80.0
    assert any(ev.reliability == "A" for ev in spoof_finding.evidence_citations)

    # Plug directly into comms_scan subgraph.
    report, updated = asyncio.run(
        run_comms_scan_workflow(
            spoof,
            agents={"agent_3_identity_protection": IdentityProtectionAgent()},
        )
    )
    assert updated.agent_statuses["AG-09"] == "complete"
    assert report.risk_summary.risk_level == "critical"


def test_ambiguous_similarity_missing_data_and_anonymity_guardrail() -> None:
    pytest.importorskip("pydantic")
    from app.agents.identity_protection import (
        ANONYMITY_REFUSAL_NOTE,
        run_identity_protection_agent,
    )
    from app.agents.orchestrator.schemas import OrchestratorState

    # Ambiguous low-evidence similarity stays low-risk with reliability C.
    ambiguous = OrchestratorState(
        task_id="id-ambig-1",
        user_id="alice",
        modality="email",
        sanitized_payload="From: team@appplee.org\nSubject: Hello",
        metadata={"domain": "appplee.org"},
    )
    amb_finding = asyncio.run(run_identity_protection_agent(ambiguous))
    assert amb_finding.status == "complete"
    if amb_finding.evidence_citations:
        assert all(ev.reliability in {"B", "C"} for ev in amb_finding.evidence_citations)

    # Missing org/domain metadata -> preserved as unknown.
    missing = OrchestratorState(
        task_id="id-missing-1",
        user_id="alice",
        modality="email",
        sanitized_payload="No headers or domain at all.",
    )
    unk = asyncio.run(run_identity_protection_agent(missing))
    assert unk.status == "unknown"
    assert unk.risk_signal is None
    assert unk.confidence is None

    # Deanonymization refusal -> skipped.
    refused = OrchestratorState(
        task_id="id-refused-1",
        user_id="alice",
        modality="email",
        sanitized_payload="anonymous account",
        metadata={"deanonymization_requested": True},
    )
    skipped = asyncio.run(run_identity_protection_agent(refused))
    assert skipped.status == "skipped"
    assert skipped.risk_signal is None
    assert ANONYMITY_REFUSAL_NOTE in skipped.limitations
