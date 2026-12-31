"""Tests for AI Prompt Privacy, Incident Response, and Chrome Protection subgraphs."""

from __future__ import annotations

import asyncio
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[3]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


def test_privacy_scan_redacts_before_agent6_and_skips_when_unselected() -> None:
    pytest.importorskip("pydantic")
    from app.agents.orchestrator.schemas import AgentFinding, OrchestratorState
    from app.workflows import (
        NO_SAFE_AI_PLATFORM_LIMITATION,
        CallableAgentAdapter,
        run_privacy_scan_workflow,
    )

    seen_by_advisor: list[str] = []
    secret = "sk-live-1234567890abcdefghijklmnop"
    email = "founder@company.example"

    async def spy_advisor(state: OrchestratorState) -> AgentFinding:
        seen_by_advisor.append(state.sanitized_payload)
        return AgentFinding(
            agent_code="AG-08",
            status="complete",
            risk_signal=30.0,
            confidence=80.0,
            summary="Advisor inspected redacted prompt only.",
        )

    # Case 1: Platform selected -> Agent 5 runs first, Agent 6 sees ONLY redacted text.
    state = OrchestratorState(
        task_id="priv-1",
        user_id="user-1",
        modality="ai_prompt",
        sanitized_payload=f"Debug key {secret} for {email}",
        metadata={"platform_id": "enterprise-api-zdr"},
    )
    report, updated = asyncio.run(
        run_privacy_scan_workflow(
            state,
            agents={"agent_6_ai_advisor": CallableAgentAdapter("AG-08", spy_advisor)},
        )
    )
    assert len(seen_by_advisor) == 1
    assert secret not in seen_by_advisor[0]
    assert email not in seen_by_advisor[0]
    assert NO_SAFE_AI_PLATFORM_LIMITATION in report.limitations
    assert updated.agent_statuses["AG-10"] == "complete"
    assert updated.agent_statuses["AG-08"] == "complete"

    # Case 2: No platform selected -> Agent 6 skipped cleanly.
    state_no_platform = OrchestratorState(
        task_id="priv-2",
        user_id="user-1",
        modality="ai_prompt",
        sanitized_payload="Summarize meeting notes",
    )
    _, updated_no_plat = asyncio.run(run_privacy_scan_workflow(state_no_platform))
    assert updated_no_plat.agent_statuses["AG-08"] == "skipped"


def test_incident_response_sets_human_approval_and_zero_auto_execution() -> None:
    pytest.importorskip("pydantic")
    from app.agents.orchestrator.schemas import MANUAL_ACTION_NOTICE, OrchestratorState
    from app.workflows import INCIDENT_WORKFLOW_SPEC, run_incident_response_workflow

    assert "agent_11_incident_response" in INCIDENT_WORKFLOW_SPEC.sequential_slots
    assert ("agent_10_explanation", "agent_11_incident_response") in INCIDENT_WORKFLOW_SPEC.edges

    state = OrchestratorState(
        task_id="inc-wf-1",
        user_id="user-1",
        modality="email",
        sanitized_payload="Suspected exposed password in chat log.",
        metadata={"incident_type": "exposed_password"},
    )
    report, updated = asyncio.run(run_incident_response_workflow(state))

    assert updated.human_approval_required is True
    assert updated.metadata["auto_executed_actions"] == 0
    assert report.manual_action_notice == MANUAL_ACTION_NOTICE
    assert any("rotate" in step.lower() for step in report.recommendations)
    assert updated.agent_statuses["AG-09"] == "complete"
    assert updated.agent_statuses["AG-12"] == "complete"


def test_chrome_protection_strips_forbidden_fields_and_supports_fast_path() -> None:
    pytest.importorskip("pydantic")
    from app.agents.orchestrator.schemas import AgentFinding, OrchestratorState
    from app.workflows import (
        MIN_PERMISSIONS_NOTICE,
        CallableAgentAdapter,
        run_chrome_protection_workflow,
    )

    # Case 1: Forbidden password/form fields stripped & intel skipped on cache hit.
    state = OrchestratorState(
        task_id="chr-1",
        user_id="user-1",
        modality="url",
        sanitized_payload="https://169.254.169.254/latest/meta-data/",
        metadata={
            "password": "should-never-be-collected",
            "form_values": "secret-field",
            "cookies": "session=abc",
        },
    )
    report, updated = asyncio.run(
        run_chrome_protection_workflow(state, skip_intel_on_cache_hit=True)
    )
    for forbidden in ("password", "form_values", "cookies"):
        assert forbidden not in updated.metadata
    assert updated.agent_statuses["AG-11"] == "skipped"
    assert updated.agent_statuses["AG-02"] == "unknown"  # SSRF blocked -> unknown
    assert MIN_PERMISSIONS_NOTICE in report.limitations

    # Case 2: Slow agent times out cleanly to unknown (graceful offline fallback).
    async def slow_url(st: OrchestratorState) -> AgentFinding:
        _ = st
        await asyncio.sleep(0.5)
        return AgentFinding(agent_code="AG-02", status="complete", summary="too late")

    timeout_state = OrchestratorState(
        task_id="chr-2",
        user_id="user-1",
        modality="url",
        sanitized_payload="https://example.com",
    )
    timeout_report, timeout_updated = asyncio.run(
        run_chrome_protection_workflow(
            timeout_state,
            agents={"agent_1_url_intel": CallableAgentAdapter("AG-02", slow_url)},
            fast_timeout_s=0.05,
        )
    )
    assert timeout_report.risk_summary.risk_level == "unknown"
    assert timeout_updated.agent_statuses["AG-02"] == "unknown"
