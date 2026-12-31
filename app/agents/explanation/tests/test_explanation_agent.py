"""End-to-end tests for Agent 10 (AG-12): grounded LLM, hallucination rejection, and pipeline."""

from __future__ import annotations

import asyncio
import json
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[4]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


def test_grounded_llm_hallucination_rejection_and_timeout_fallback() -> None:
    pytest.importorskip("pydantic")
    from app.agents.explanation import run_explanation_agent
    from app.agents.orchestrator.schemas import (
        AgentFinding,
        EvidenceItem,
        OrchestratorState,
        RiskSummary,
    )
    from app.integrations.llm_gateway import LLMGateway, ProviderRawOutput

    upstream = [
        AgentFinding(
            agent_code="AG-02",
            status="complete",
            risk_signal=82.0,
            confidence=85.0,
            evidence_citations=[
                EvidenceItem(
                    id="ev-url-1",
                    label="Lookalike domain",
                    detail="micros0ft.com resembles microsoft.com",
                    severity="high",
                    source="AG-02",
                    reliability="A",
                )
            ],
            summary="Homoglyph lookalike flagged.",
        )
    ]
    risk = RiskSummary(
        risk_level="critical",
        experimental_score=82.0,
        confidence_percent=85.0,
        confidence_band="high",
        trust_status="evidence-only",
    )

    # 1. Valid grounded LLM citation passes.
    class ValidLLM:
        name = "valid_llm"
        model = "m"

        def generate(self, **kwargs):  # type: ignore[no-untyped-def]
            _ = kwargs
            return ProviderRawOutput(
                provider="valid_llm",
                model="m",
                text=json.dumps(
                    {
                        "summary": "High-risk lookalike domain detected.",
                        "why_it_matters": "Entering credentials on a lookalike site risks takeover.",
                        "potential_consequences": ["Credential theft"],
                        "recommended_actions": ["Open account.microsoft.com directly."],
                        "citations": [
                            {"source_agent": "AG-02", "finding_id": "ev-url-1", "excerpt": "micros0ft.com"}
                        ],
                    }
                ),
            )

    state_ok = OrchestratorState(task_id="exp-ok", user_id="alice", modality="url", metadata={"claimed_org": "Microsoft"})
    finding_ok, out_ok = asyncio.run(
        run_explanation_agent(state_ok, findings=upstream, risk_summary=risk, llm_gateway=LLMGateway([ValidLLM()]))
    )
    assert finding_ok.status == "complete"
    assert out_ok.generation_backend == "llm_verified:valid_llm"
    assert {c.finding_id for c in out_ok.citations} == {"ev-url-1"}
    assert all(c.verified is True for c in out_ok.citations)

    # 2. Hallucinated citation ID MUST trigger safe fallback.
    class HallucinatingLLM:
        name = "bad_llm"
        model = "m"

        def generate(self, **kwargs):  # type: ignore[no-untyped-def]
            _ = kwargs
            return ProviderRawOutput(
                provider="bad_llm",
                model="m",
                text=json.dumps(
                    {
                        "summary": "Fabricated hit.",
                        "why_it_matters": "Fake reason.",
                        "citations": [
                            {"source_agent": "AG-11", "finding_id": "fake-999", "excerpt": "invented"}
                        ],
                    }
                ),
            )

    state_hal = OrchestratorState(task_id="exp-hal", user_id="alice", modality="url")
    _, out_hal = asyncio.run(
        run_explanation_agent(state_hal, findings=upstream, risk_summary=risk, llm_gateway=LLMGateway([HallucinatingLLM()]))
    )
    assert out_hal.generation_backend == "deterministic_fallback_after_citation_rejection"
    assert "fake-999" in out_hal.dropped_unverified_citations
    assert all(c.finding_id == "ev-url-1" for c in out_hal.citations)

    # 3. Timeout error falls back seamlessly to deterministic verified report.
    class TimeoutLLM:
        name = "timeout_llm"
        model = "m"

        def generate(self, **kwargs):  # type: ignore[no-untyped-def]
            _ = kwargs
            raise TimeoutError("gateway timed out")

    state_to = OrchestratorState(task_id="exp-to", user_id="alice", modality="url")
    _, out_to = asyncio.run(
        run_explanation_agent(state_to, findings=upstream, risk_summary=risk, llm_gateway=LLMGateway([TimeoutLLM()]))
    )
    assert out_to.generation_backend == "deterministic_fallback_after_llm_error"
    assert out_to.confirmed_findings


def test_full_pipeline_agent_1_7_9_to_agent_10_grounded_citations() -> None:
    pytest.importorskip("pydantic")
    from app.agents.explanation import run_explanation_agent
    from app.agents.orchestrator.schemas import EvidenceItem, OrchestratorState
    from app.agents.risk_assessment import run_risk_assessment_agent, to_orchestrator_risk_summary
    from app.agents.threat_intelligence import (
        ThreatIntelligenceService,
        UrlhausAdapter,
        run_threat_intelligence_agent,
    )
    from app.agents.url_intelligence import (
        HTTPS_SAFETY_NOTE,
        UrlFindingOutput,
        run_url_intelligence_agent,
    )

    now = datetime(2026, 12, 28, 0, 0, tzinfo=timezone.utc)
    recent = (now - timedelta(days=1)).isoformat()

    class StubUrlSvc:
        async def analyze(self, inp):  # type: ignore[no-untyped-def]
            return UrlFindingOutput(
                status="complete",
                normalized_url=inp.url,
                registered_domain="micros0ft.com",
                risk_signal=82.0,
                confidence=86.0,
                evidence_citations=[
                    EvidenceItem(
                        id="ev-ag1-homo",
                        label="Homoglyph domain",
                        detail="micros0ft.com substitutes zero for 'o'.",
                        severity="high",
                        source="AG-02",
                        reliability="A",
                    )
                ],
                limitations=[HTTPS_SAFETY_NOTE],
                summary="Homoglyph phishing URL.",
            )

    def uh_hit(method, url, headers, body, timeout):  # type: ignore[no-untyped-def]
        _ = (method, url, headers, body, timeout)
        return 200, {"query_status": "ok", "threat": "phishing", "date_added": recent, "id": "uh-7"}

    state = OrchestratorState(
        task_id="pipe-1-7-9-10",
        user_id="alice",
        modality="url",
        sanitized_payload="https://micros0ft.com/login",
        metadata={"claimed_org": "Microsoft"},
    )
    f1 = asyncio.run(run_url_intelligence_agent(state, service=StubUrlSvc()))  # type: ignore[arg-type]
    f7 = asyncio.run(
        run_threat_intelligence_agent(
            state,
            service=ThreatIntelligenceService(adapters=[UrlhausAdapter(http_call=uh_hit)]),
            now=now,
        )
    )
    f9, risk_out = asyncio.run(run_risk_assessment_agent(state, findings=[f1, f7]))
    risk_sum = to_orchestrator_risk_summary(risk_out)

    f10, exp_out = asyncio.run(
        run_explanation_agent(state, findings=[f1, f7, f9], risk_summary=risk_sum)
    )

    valid_ids = {ev.id for f in (f1, f7, f9) for ev in f.evidence_citations}
    assert f10.agent_code == "AG-12"
    assert f10.status == "complete"
    assert exp_out.citations
    # 100% of explanation citations trace directly back to upstream supplied evidence.
    assert {c.finding_id for c in exp_out.citations}.issubset(valid_ids)
    assert exp_out.dropped_unverified_citations == []
    assert any("microsoft.com" in alt.official_url for alt in exp_out.safer_alternatives)
