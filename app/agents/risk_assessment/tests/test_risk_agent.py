"""Full scan-loop integration tests: Agent 1 + Agent 7 -> Agent 9 (risk_assessments persistence)."""

from __future__ import annotations

import asyncio
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[4]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


def test_full_scan_loop_agent1_plus_agent7_to_agent9_malicious() -> None:
    pytest.importorskip("pydantic")
    from app.agents.orchestrator.schemas import OrchestratorState
    from app.agents.risk_assessment import (
        InMemoryRiskRepository,
        build_risk_assessment_row,
        run_risk_assessment_agent,
        to_orchestrator_risk_summary,
    )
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

    now = datetime(2026, 12, 27, 12, 0, tzinfo=timezone.utc)
    recent = (now - timedelta(days=1)).isoformat()

    class SuspiciousUrlService:
        async def analyze(self, inp):  # type: ignore[no-untyped-def]
            return UrlFindingOutput(
                status="complete",
                normalized_url=inp.url,
                registered_domain="xn--pple-43d.xyz",
                risk_signal=82.0,
                confidence=88.0,
                limitations=[HTTPS_SAFETY_NOTE],
                summary="Punycode lookalike URL detected.",
            )

    def urlhaus_hit(method, url, headers, body, timeout):  # type: ignore[no-untyped-def]
        _ = (method, url, headers, body, timeout)
        return 200, {"query_status": "ok", "threat": "phishing", "date_added": recent, "id": "uh-42"}

    state = OrchestratorState(
        task_id="loop-mal-1",
        user_id="alice-tenant",
        modality="url",
        sanitized_payload="https://xn--pple-43d.xyz/login",
    )

    ag1_finding = asyncio.run(
        run_url_intelligence_agent(state, service=SuspiciousUrlService())  # type: ignore[arg-type]
    )
    ag7_finding = asyncio.run(
        run_threat_intelligence_agent(
            state,
            service=ThreatIntelligenceService(adapters=[UrlhausAdapter(http_call=urlhaus_hit)]),
            now=now,
        )
    )

    risk_repo = InMemoryRiskRepository()
    ag9_finding, risk_out = asyncio.run(
        run_risk_assessment_agent(
            state,
            findings=[ag1_finding, ag7_finding],
            risk_repo=risk_repo,
        )
    )

    assert ag9_finding.agent_code == "AG-09"
    assert ag9_finding.status == "complete"
    assert risk_out.risk_level == "critical"
    assert risk_out.risk_score is not None and risk_out.risk_score >= 80.0
    assert risk_out.confidence.score != risk_out.risk_score
    assert risk_out.calibration.status == "uncalibrated_hypothesis"

    # Verify persisted risk_assessments row + RLS tenant isolation.
    expected_scan_id = build_risk_assessment_row(state, risk_out)["scan_id"]
    row = risk_repo.get_by_scan(expected_scan_id, user_id="alice-tenant")
    assert row is not None
    assert row["risk_level"] == "critical"
    assert row["score_formula_version"] == "exp-v1"

    with pytest.raises(PermissionError):
        risk_repo.get_by_scan(expected_scan_id, user_id="bob-tenant")

    summary = to_orchestrator_risk_summary(risk_out)
    assert summary.risk_level == "critical"
    assert summary.component_scores["T_threat_intel"] is not None
    assert summary.component_scores["I_identity_infra"] is not None


def test_full_scan_loop_no_match_is_not_safe_and_ssrf_unknown() -> None:
    pytest.importorskip("pydantic")
    from app.agents.orchestrator.schemas import OrchestratorState
    from app.agents.risk_assessment import (
        InMemoryRiskRepository,
        build_risk_assessment_row,
        run_risk_assessment_agent,
    )
    from app.agents.threat_intelligence import (
        NO_MATCH_IS_NOT_SAFE_NOTE,
        ThreatIntelligenceService,
        UrlhausAdapter,
        run_threat_intelligence_agent,
    )
    from app.agents.url_intelligence import run_url_intelligence_agent

    def empty_feed(method, url, headers, body, timeout):  # type: ignore[no-untyped-def]
        _ = (method, url, headers, body, timeout)
        return 200, {"query_status": "no_results"}

    state = OrchestratorState(
        task_id="loop-unk-1",
        user_id="alice-tenant",
        modality="url",
        sanitized_payload="http://169.254.169.254/latest/meta-data/",
    )

    ag1_finding = asyncio.run(
        run_url_intelligence_agent(
            state,
            include_dns=False,
            include_rdap=False,
            fetch_page_preview=False,
        )
    )
    ag7_finding = asyncio.run(
        run_threat_intelligence_agent(
            state,
            service=ThreatIntelligenceService(adapters=[UrlhausAdapter(http_call=empty_feed)]),
        )
    )

    assert ag1_finding.status == "unknown"
    assert ag7_finding.status == "unknown"

    risk_repo = InMemoryRiskRepository()
    ag9_finding, risk_out = asyncio.run(
        run_risk_assessment_agent(
            state,
            findings=[ag1_finding, ag7_finding],
            risk_repo=risk_repo,
        )
    )

    assert ag9_finding.status == "unknown"
    assert ag9_finding.risk_signal is None
    assert risk_out.risk_level == "insufficient_data"
    assert risk_out.risk_score is None
    assert risk_out.confidence.score == 0.0
    assert risk_out.confidence.band == "unverified"
    assert NO_MATCH_IS_NOT_SAFE_NOTE in risk_out.unknowns

    row = risk_repo.get_by_scan(
        build_risk_assessment_row(state, risk_out)["scan_id"],
        user_id="alice-tenant",
    )
    assert row is not None
    assert row["risk_level"] == "unknown"
    assert row["trust_status"] == "unknown"
    assert row["experimental_score"] is None
