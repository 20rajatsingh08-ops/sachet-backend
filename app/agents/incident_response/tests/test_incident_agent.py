"""End-to-end tests for Agent 11 (Incident Response) LangGraph node and guardrails."""

from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[4]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


def test_exposed_password_payment_scam_and_suspicious_link_incidents() -> None:
    pytest.importorskip("pydantic")
    from app.agents.incident_response import (
        ZERO_AUTO_EXECUTION_NOTE,
        InMemoryIncidentRepository,
        run_incident_response_agent,
    )
    from app.agents.orchestrator.schemas import OrchestratorState

    repo = InMemoryIncidentRepository()
    secret = "sk-live-1234567890abcdefghijklmnop"

    # 1. Exposed password / secret.
    st_pwd = OrchestratorState(
        task_id="inc-pwd-1",
        user_id="alice",
        modality="email",
        sanitized_payload=f"Committed key {secret} to public repo.",
        metadata={"incident_type": "exposed_password", "severity": "critical", "affected_asset": "github"},
    )
    f_pwd, out_pwd = asyncio.run(run_incident_response_agent(st_pwd, repo=repo))
    assert f_pwd.status == "complete"
    assert st_pwd.human_approval_required is True
    assert st_pwd.metadata["auto_executed_actions"] == 0
    assert out_pwd is not None and out_pwd.zero_automated_execution is True
    assert all(s.requires_human_approval is True for s in out_pwd.playbook_steps)
    assert ZERO_AUTO_EXECUTION_NOTE in f_pwd.limitations
    assert secret not in json.dumps(f_pwd.model_dump())

    # 2. Payment scam.
    st_pay = OrchestratorState(
        task_id="inc-pay-1",
        user_id="alice",
        modality="sms",
        sanitized_payload="Sent wire transfer to fraudulent invoice.",
        metadata={"incident_type": "payment_scam", "severity": "high"},
    )
    f_pay, out_pay = asyncio.run(run_incident_response_agent(st_pay, repo=repo))
    assert f_pay.status == "complete"
    assert out_pay is not None and any("bank" in s.title.lower() for s in out_pay.playbook_steps)

    # 3. Suspicious link.
    st_lnk = OrchestratorState(
        task_id="inc-lnk-1",
        user_id="alice",
        modality="url",
        sanitized_payload="Clicked lookalike Microsoft login link.",
        metadata={"incident_type": "suspicious_link", "severity": "medium"},
    )
    f_lnk, out_lnk = asyncio.run(run_incident_response_agent(st_lnk, repo=repo))
    assert f_lnk.status == "complete"
    assert out_lnk is not None and out_lnk.playbook_steps[0].phase == "containment"


def test_incomplete_context_unknown_and_workflow_integration() -> None:
    pytest.importorskip("pydantic")
    from app.agents.incident_response import (
        IncidentResponseAgent,
        run_incident_response_agent,
    )
    from app.agents.orchestrator.schemas import OrchestratorState
    from app.workflows.incident_response import run_incident_response_workflow

    # Missing incident_type and empty summary -> preserves explicit unknown notes.
    incomplete = OrchestratorState(
        task_id="inc-unk-1",
        user_id="alice",
        modality="email",
        sanitized_payload="",
    )
    finding, out = asyncio.run(run_incident_response_agent(incomplete))
    assert finding.status == "unknown"
    assert finding.risk_signal is None
    assert finding.confidence is None
    assert incomplete.human_approval_required is True
    assert any("not explicitly specified" in u.lower() for u in finding.unknowns)
    assert out is not None and out.zero_automated_execution is True

    # Plug into incident_response workflow subgraph.
    wf_state = OrchestratorState(
        task_id="inc-wf-2",
        user_id="alice",
        modality="email",
        sanitized_payload="Suspicious credential prompt clicked.",
        metadata={"incident_type": "suspicious_link"},
    )
    report, updated = asyncio.run(
        run_incident_response_workflow(
            wf_state,
            agents={"incident_detection": IncidentResponseAgent()},
        )
    )
    assert updated.human_approval_required is True
    assert updated.metadata["auto_executed_actions"] == 0
    assert report.risk_summary.risk_level in {"high", "critical"}
