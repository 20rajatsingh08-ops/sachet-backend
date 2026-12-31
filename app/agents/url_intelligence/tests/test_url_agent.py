"""Tests for Agent 1 (AG-02) LangGraph node, ML feature pipeline, and workflow integration."""

from __future__ import annotations

import asyncio
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[4]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


def test_ml_features_missing_model_fallback_and_https_not_safe() -> None:
    pytest.importorskip("pydantic")
    from app.agents.url_intelligence.ml_features import (
        FEATURE_ORDER,
        UrlRiskModelScorer,
        extract_url_ml_features,
    )
    from app.agents.url_intelligence.schemas import (
        RedirectHop,
        UrlBehaviorIndicators,
        UrlFindingOutput,
    )

    benign_http = UrlFindingOutput(
        status="complete",
        normalized_url="https://example.com/",
        registered_domain="example.com",
        behavior=UrlBehaviorIndicators(uses_https=True),
        summary="Benign URL",
    )
    suspicious = UrlFindingOutput(
        status="complete",
        normalized_url="https://xn--pple-43d.xyz/login",
        registered_domain="xn--pple-43d.xyz",
        redirect_chain=[
            RedirectHop(step=1, url="https://a.xyz", status_code=302, location_host="a.xyz", is_cross_domain=False),
            RedirectHop(step=2, url="https://b.xyz", status_code=302, location_host="b.xyz", is_cross_domain=True),
            RedirectHop(step=3, url="https://c.xyz", status_code=200, location_host="c.xyz", is_cross_domain=True),
        ],
        behavior=UrlBehaviorIndicators(
            uses_https=True,
            has_punycode=True,
            has_mixed_script=True,
            has_suspicious_tld=True,
            has_password_input=True,
        ),
        summary="Suspicious redirect-heavy URL",
    )

    feats_benign = extract_url_ml_features(benign_http)
    assert set(feats_benign.keys()) == set(FEATURE_ORDER)

    # Missing .json/.bin model artifact falls back cleanly to heuristic scorer.
    scorer = UrlRiskModelScorer(model_path="/nonexistent/url_model.json")
    assert scorer.backend == "heuristic_fallback"

    benign_score = scorer.score(benign_http)
    susp_score = scorer.score(suspicious)
    assert benign_score.model_backend == "heuristic_fallback"
    assert benign_score.score > 0.0  # HTTPS alone never drops risk to zero.
    assert susp_score.score > 70.0
    assert susp_score.score > benign_score.score


def test_agent_handles_ssrf_blocks_and_integrates_with_website_workflow() -> None:
    pytest.importorskip("pydantic")
    from app.agents.orchestrator.schemas import OrchestratorState
    from app.agents.url_intelligence.agent import (
        UrlIntelligenceAgent,
        run_url_intelligence_agent,
    )
    from app.agents.url_intelligence.schemas import (
        HTTPS_SAFETY_NOTE,
        UrlFindingOutput,
    )
    from app.workflows.website_scan import run_website_scan_workflow

    # Zero SSRF bypasses through the LangGraph agent node.
    for blocked in (
        "http://169.254.169.254/latest/meta-data/",
        "http://127.0.0.1:8000/admin",
        "https://metadata.google.internal/",
        "http://[::1]/",
        "http://[fd00::1]/secret",
        "javascript:alert(1)",
    ):
        st = OrchestratorState(
            task_id="ssrf-check",
            user_id="user-1",
            modality="url",
            sanitized_payload=blocked,
        )
        finding = asyncio.run(
            run_url_intelligence_agent(
                st,
                include_dns=False,
                include_rdap=False,
                fetch_page_preview=False,
            )
        )
        assert finding.status == "unknown", f"SSRF bypass for {blocked}"
        assert finding.risk_signal is None
        assert finding.confidence is None
        assert HTTPS_SAFETY_NOTE in finding.limitations

    # Benign URL via stubbed UrlIntelligenceService plugged directly into website_scan subgraph.
    class StubService:
        async def analyze(self, inp):  # type: ignore[no-untyped-def]
            return UrlFindingOutput(
                status="complete",
                normalized_url=inp.url,
                registered_domain="example.com",
                risk_signal=12.0,
                confidence=85.0,
                limitations=[HTTPS_SAFETY_NOTE],
                summary="Benign URL baseline complete.",
            )

    web_state = OrchestratorState(
        task_id="wf-url-1",
        user_id="user-1",
        modality="url",
        sanitized_payload="https://example.com/",
    )
    report, updated = asyncio.run(
        run_website_scan_workflow(
            web_state,
            agents={"agent_1_url_intel": UrlIntelligenceAgent(service=StubService())},  # type: ignore[arg-type]
        )
    )
    assert updated.agent_statuses["AG-02"] == "complete"
    assert report.risk_summary.risk_level == "low"
    assert HTTPS_SAFETY_NOTE in report.limitations


def test_agent_handles_unexpected_exception_safely() -> None:
    pytest.importorskip("pydantic")
    from app.agents.orchestrator.schemas import OrchestratorState
    from app.agents.url_intelligence.agent import run_url_intelligence_agent

    class BoomService:
        async def analyze(self, inp):  # type: ignore[no-untyped-def]
            _ = inp
            raise RuntimeError("boom sk-live-1234567890abcdefghijklmnop")

    st = OrchestratorState(
        task_id="err-url-1",
        user_id="user-1",
        modality="url",
        sanitized_payload="https://example.com",
    )
    finding = asyncio.run(run_url_intelligence_agent(st, service=BoomService()))  # type: ignore[arg-type]
    assert finding.status == "failed"
    assert finding.risk_signal is None
    assert "sk-live-1234567890abcdefghijklmnop" not in finding.summary
