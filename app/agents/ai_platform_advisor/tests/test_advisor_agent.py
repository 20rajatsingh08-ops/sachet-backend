"""End-to-end tests for Agent 6 (AI Platform Privacy Advisor) citations, disclosures, and wiring."""

from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[4]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


def test_grounded_citations_persistence_and_tenant_isolation() -> None:
    pytest.importorskip("pydantic")
    from app.agents.ai_platform_advisor import (
        NEVER_100_SAFE_NOTE,
        AiPlatformAdvisorAgent,
        InMemoryPolicyComparisonRepository,
        run_ai_platform_advisor_agent,
    )
    from app.agents.orchestrator.schemas import OrchestratorState
    from app.agents.privacy_guardian import PrivacyGuardianAgent
    from app.workflows.privacy_scan import run_privacy_scan_workflow

    secret = "sk-live-1234567890abcdefghijklmnop"
    repo = InMemoryPolicyComparisonRepository()

    state = OrchestratorState(
        task_id="adv-e2e-1",
        user_id="alice",
        modality="ai_prompt",
        sanitized_payload=f"Analyze logs containing {secret}",
        metadata={
            "platform_id": "consumer-chat-optout",
            "platform_tier": "consumer",
            "data_sensitivity": "high",
            "compare_with": "enterprise-api-zdr",
        },
    )

    report, updated = asyncio.run(
        run_privacy_scan_workflow(
            state,
            agents={
                "agent_5_privacy_guardian": PrivacyGuardianAgent(),
                "agent_6_ai_advisor": AiPlatformAdvisorAgent(comparison_repo=repo),
            },
        )
    )
    assert updated.agent_statuses["AG-10"] == "complete"
    assert updated.agent_statuses["AG-08"] == "complete"
    assert NEVER_100_SAFE_NOTE in report.limitations
    assert secret not in json.dumps(report.model_dump())

    saved = repo.list_for_user("alice", requester_id="alice")
    assert len(saved) == 1
    assert saved[0]["sensitivity_level"] == "high"
    assert "consumer-chat-optout" in saved[0]["selected_policy_ids"]
    assert "enterprise-api-zdr" in saved[0]["selected_policy_ids"]
    assert secret not in json.dumps(saved)

    with pytest.raises(PermissionError):
        repo.list_for_user("alice", requester_id="bob")

    # Unselected platform skips cleanly.
    skipped = asyncio.run(
        run_ai_platform_advisor_agent(
            OrchestratorState(
                task_id="adv-skip-1",
                user_id="alice",
                modality="ai_prompt",
                sanitized_payload="hello",
            )
        )
    )
    assert skipped.status == "skipped"
    assert skipped.risk_signal is None


def test_stale_and_missing_policy_disclosures() -> None:
    pytest.importorskip("pydantic")
    from app.agents.ai_platform_advisor import (
        NEVER_100_SAFE_NOTE,
        run_ai_platform_advisor_agent,
    )
    from app.agents.orchestrator.schemas import OrchestratorState

    unverified = asyncio.run(
        run_ai_platform_advisor_agent(
            OrchestratorState(
                task_id="adv-unv-1",
                user_id="alice",
                modality="ai_prompt",
                sanitized_payload="Summarize roadmap",
                metadata={"platform_id": "free-unverified-wrapper"},
            )
        )
    )
    assert unverified.status == "complete"
    assert any("unverified" in u.lower() for u in unverified.unknowns)
    assert NEVER_100_SAFE_NOTE in unverified.limitations

    missing = asyncio.run(
        run_ai_platform_advisor_agent(
            OrchestratorState(
                task_id="adv-miss-1",
                user_id="alice",
                modality="ai_prompt",
                sanitized_payload="Summarize roadmap",
                metadata={"platform_id": "totally-unknown-ai-tool"},
            )
        )
    )
    assert missing.status == "unknown"
    assert missing.risk_signal is None
    assert missing.confidence is None
    assert missing.unknowns
