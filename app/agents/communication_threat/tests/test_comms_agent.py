"""Integration tests for Agent 2 (AG-01/AG-03) LangGraph node, NLP fallback, and DMARC rule."""

from __future__ import annotations

import asyncio
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[4]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


def test_dmarc_pass_with_phishing_body_still_flags_high_risk() -> None:
    pytest.importorskip("pydantic")
    from app.agents.communication_threat import (
        AUTH_EVIDENCE_ONLY_NOTE,
        TransformerCommsClassifier,
        run_communication_threat_agent,
    )
    from app.agents.orchestrator.schemas import OrchestratorState

    state = OrchestratorState(
        task_id="comms-dmarc-1",
        user_id="alice",
        modality="email",
        sanitized_payload=(
            "From: finance@compromised-vendor.example\n"
            "Reply-To: attacker@evil-cashout.example\n"
            "Subject: URGENT: Final notice - wire transfer overdue\n"
            "Authentication-Results: mx.example; spf=pass dkim=pass dmarc=pass\n"
            "Please act now, verify your password, and send $4,500 wire transfer today."
        ),
    )

    clf = TransformerCommsClassifier(model_name_or_path="/nonexistent/deberta-model")
    finding = asyncio.run(run_communication_threat_agent(state, classifier=clf))

    assert finding.agent_code == "AG-01"
    assert finding.status == "complete"
    assert finding.risk_signal is not None and finding.risk_signal >= 80.0
    assert AUTH_EVIDENCE_ONLY_NOTE in finding.limitations
    assert clf.backend == "lexical_fallback"
    assert "lexical_fallback" in finding.summary


def test_benign_sms_payment_scam_and_missing_model_fallback() -> None:
    pytest.importorskip("pydantic")
    from app.agents.communication_threat import (
        CommunicationThreatAgent,
        TransformerCommsClassifier,
        run_communication_threat_agent,
    )
    from app.agents.orchestrator.schemas import OrchestratorState
    from app.workflows.comms_scan import run_comms_scan_workflow

    # Benign email -> low risk score.
    benign = OrchestratorState(
        task_id="comms-benign-1",
        user_id="alice",
        modality="email",
        sanitized_payload="From: team@company.example\nSubject: Weekly standup\nSee you on Tuesday.",
    )
    benign_finding = asyncio.run(run_communication_threat_agent(benign))
    assert benign_finding.status == "complete"
    assert benign_finding.risk_signal is not None and benign_finding.risk_signal < 30.0

    # SMS payment scam -> AG-03 high risk.
    sms = OrchestratorState(
        task_id="comms-sms-1",
        user_id="alice",
        modality="sms",
        sanitized_payload="URGENT customs fee! Pay Rs 500 via UPI or share OTP within 1 hour: https://bit.ly/fake",
    )
    sms_finding = asyncio.run(run_communication_threat_agent(sms))
    assert sms_finding.agent_code == "AG-03"
    assert sms_finding.risk_signal is not None and sms_finding.risk_signal >= 75.0

    # Orchestrator comms_scan subgraph integration.
    report, updated = asyncio.run(
        run_comms_scan_workflow(
            sms,
            agents={
                "agent_2_comms_threat": CommunicationThreatAgent(
                    agent_code="AG-03",
                    classifier=TransformerCommsClassifier("/missing/distilbert"),
                )
            },
        )
    )
    assert updated.agent_statuses["AG-03"] == "complete"
    assert report.risk_summary.risk_level in {"high", "critical"}


def test_agent_handles_exception_and_empty_safely() -> None:
    pytest.importorskip("pydantic")
    from app.agents.communication_threat import run_communication_threat_agent
    from app.agents.orchestrator.schemas import OrchestratorState

    class BoomService:
        def analyze(self, inp):  # type: ignore[no-untyped-def]
            _ = inp
            raise RuntimeError("boom sk-live-1234567890abcdefghijklmnop")

    st = OrchestratorState(
        task_id="comms-err-1",
        user_id="alice",
        modality="email",
        sanitized_payload="hello",
    )
    failed = asyncio.run(run_communication_threat_agent(st, service=BoomService()))  # type: ignore[arg-type]
    assert failed.status == "failed"
    assert failed.risk_signal is None
    assert "sk-live-1234567890abcdefghijklmnop" not in failed.summary

    empty = OrchestratorState(
        task_id="comms-empty-1",
        user_id="alice",
        modality="sms",
        sanitized_payload="",
    )
    unk = asyncio.run(run_communication_threat_agent(empty))
    assert unk.status == "unknown"
    assert unk.risk_signal is None
