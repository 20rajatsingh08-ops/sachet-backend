"""API & Agent 10 integration tests for Website and AI Alternative Recommendation Engine."""

from __future__ import annotations

import asyncio

import pytest

from app.agents.explanation.schemas import ExplanationInput
from app.agents.explanation.service import ExplanationService
from app.agents.orchestrator.schemas import AgentFinding, EvidenceItem, RiskSummary
from app.repositories.policy_repo import AiPlatformComparisonRepository


def test_recommendations_websites_and_ai_tools_endpoints() -> None:
    pytest.importorskip("jwt")
    from fastapi.testclient import TestClient

    from app.core.security import AuthenticatedUser, get_current_user
    from app.main import app

    def _override_user() -> AuthenticatedUser:
        return AuthenticatedUser(
            user_id="user_rec_test_1",
            email="tester@example.com",
            role="analyst",
            workspace_id="ws-1",
            raw_claims_sub="user_rec_test_1",
        )

    app.dependency_overrides[get_current_user] = _override_user
    client = TestClient(app)

    try:
        web_resp = client.post(
            "/api/v1/recommendations/websites",
            json={
                "url": "https://micros0ft-verify-auth.example/login",
                "claimed_brand": "microsoft",
                "risk_level": "critical",
                "suspicious_indicators": ["Homograph character swap"],
            },
        )
        assert web_resp.status_code == 200
        web_data = web_resp.json()
        assert web_data["summary"]["https_alone_is_not_proof"] is True
        assert any(
            alt["official_url"].startswith("https://account.microsoft.com")
            for alt in web_data["result"]["website_alternatives"]
        )

        ai_resp = client.post(
            "/api/v1/recommendations/ai-tools",
            json={
                "selected_platform": "Consumer ChatGPT",
                "intended_task_summary": "incident triage",
                "data_sensitivity": "confidential",
                "raw_prompt_or_document": "Rotate sk-live-secret1234567890abcdef and notify alice@example.com",
            },
        )
        assert ai_resp.status_code == 200
        ai_data = ai_resp.json()
        bundle = ai_data["bundle"]
        snapshot = ai_data["comparisonSnapshot"]

        assert bundle["recommendation"]["no_ai_platform_is_100_percent_safe"] is True
        assert snapshot["user_id"] == "user_rec_test_1"
        assert snapshot["sensitivity_level"] == "confidential"
        assert len(snapshot["selected_policy_ids"]) >= 1
        handoff_text = bundle["handoff"]["sanitized_prompt"]
        assert "sk-live-secret1234567890abcdef" not in handoff_text
        assert "alice@example.com" not in handoff_text
    finally:
        app.dependency_overrides.pop(get_current_user, None)


def test_ai_platform_comparison_repo_requires_user_id_and_scrubs_secrets() -> None:
    repo = AiPlatformComparisonRepository()

    with pytest.raises(ValueError, match="user_id"):
        asyncio.run(
            repo.save_snapshot(
                user_id="",
                task_kind="triage",
                sensitivity_level="confidential",
                selected_policy_ids=["enterprise_api"],
                summary_note="test",
            )
        )

    snapshot = asyncio.run(
        repo.save_snapshot(
            user_id="user_rls_123",
            task_kind="triage",
            sensitivity_level="confidential",
            selected_policy_ids=["enterprise_api"],
            summary_note="Do not leak sk-live-secret1234567890abcdef",
        )
    )
    assert snapshot["user_id"] == "user_rls_123"
    assert "sk-live-secret1234567890abcdef" not in snapshot["summary_note"]


def test_agent10_explanation_populates_safer_alternatives() -> None:
    service = ExplanationService()
    finding = AgentFinding(
        agent_code="AG-01",
        status="complete",
        summary="Lookalike Microsoft login page detected behind HTTPS.",
        confidence=94.0,
        evidence_citations=[
            EvidenceItem(
                id="ev-ms-1",
                source="AG-01",
                label="Homograph Hostname",
                detail="micros0ft-login.example mimics microsoft.com",
                severity="critical",
                reliability="A",
            )
        ],
    )
    out = service.build_report(
        ExplanationInput(
            task_id="task_exp_rec",
            modality="url",
            claimed_brand_or_topic="microsoft",
            agent_findings=[finding],
            risk_assessment=RiskSummary(
                risk_score=91.0,
                risk_level="critical",
                confidence_percent=94.0,
                confidence_band="high",
            ),
        )
    )
    assert len(out.safer_alternatives) >= 1
    assert any("microsoft.com" in alt.official_url for alt in out.safer_alternatives)
