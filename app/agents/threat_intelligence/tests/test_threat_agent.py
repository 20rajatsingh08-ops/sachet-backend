"""End-to-end tests for Agent 7 (AG-11) conflict resolution, cache hits, outages, and contracts."""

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


def test_multi_source_conflict_partial_outage_and_audit_safety() -> None:
    pytest.importorskip("pydantic")
    from app.agents.orchestrator.schemas import OrchestratorState
    from app.agents.threat_intelligence import (
        NO_MATCH_IS_NOT_SAFE_NOTE,
        CertificateTransparencyAdapter,
        InMemoryThreatCacheRepository,
        ThreatIntelligenceService,
        UrlhausAdapter,
        VirusTotalAdapter,
        run_threat_intelligence_agent,
    )
    from app.integrations.redis_client import InMemoryCacheClient

    now = datetime(2026, 12, 27, 12, 0, tzinfo=timezone.utc)
    recent_iso = (now - timedelta(days=2)).isoformat()
    stale_iso = (now - timedelta(days=90)).isoformat()

    def urlhaus_hit(method, url, headers, body, timeout):  # type: ignore[no-untyped-def]
        _ = (method, url, headers, body, timeout)
        return 200, {"query_status": "ok", "threat": "phishing", "date_added": recent_iso, "id": "u-99"}

    def ct_info(method, url, headers, params, timeout):  # type: ignore[no-untyped-def]
        _ = (method, url, headers, params, timeout)
        return 200, [{"id": "ct-77", "entry_timestamp": stale_iso}]

    def vt_429(method, url, headers, body, timeout):  # type: ignore[no-untyped-def]
        _ = (method, url, headers, body, timeout)
        return 429, {}

    cache = InMemoryCacheClient()
    svc = ThreatIntelligenceService(
        adapters=[
            UrlhausAdapter(http_call=urlhaus_hit),
            CertificateTransparencyAdapter(http_call=ct_info),
            VirusTotalAdapter(api_key="vt-key", http_call=vt_429),
        ],
        cache=cache,
    )
    repo = InMemoryThreatCacheRepository()
    audits: list[dict[str, object]] = []

    state = OrchestratorState(
        task_id="intel-agent-1",
        user_id="alice-1",
        modality="url",
        sanitized_payload="evil-domain.example",
        metadata={"indicator_kind": "domain"},
    )

    finding = asyncio.run(
        run_threat_intelligence_agent(
            state,
            service=svc,
            indicator_repo=repo,
            audit_emitter=audits.append,
            now=now,
        )
    )
    assert finding.agent_code == "AG-11"
    assert finding.status == "complete"
    assert finding.risk_signal is not None and finding.risk_signal >= 70.0
    assert finding.confidence is not None and finding.confidence < 85.0  # lowered by partial outage
    assert NO_MATCH_IS_NOT_SAFE_NOTE in finding.limitations
    assert any("conflict" in u.lower() for u in finding.unknowns)
    assert any("rate_limited" in u for u in finding.unknowns)

    # Repo recorded quota_limited status + digest-only indicator row (no raw URLs/tokens).
    assert repo.sources["virustotal"]["status"] == "quota_limited"
    assert len(repo.indicators) == 1
    assert "evil-domain.example" not in json.dumps(list(repo.indicators.values()))

    # Audit event is metadata-only and user-scoped.
    assert len(audits) == 1
    assert audits[0]["user_id"] == "alice-1"
    assert "evil-domain.example" not in json.dumps(audits[0])


def test_total_outage_no_match_and_workflow_integration() -> None:
    pytest.importorskip("pydantic")
    from app.agents.orchestrator.schemas import OrchestratorState
    from app.agents.threat_intelligence import (
        NO_MATCH_IS_NOT_SAFE_NOTE,
        ThreatIntelligenceAgent,
        ThreatIntelligenceService,
        UrlhausAdapter,
        VirusTotalAdapter,
    )
    from app.workflows.website_scan import run_website_scan_workflow

    def down(method, url, headers, body, timeout):  # type: ignore[no-untyped-def]
        _ = (method, url, headers, body, timeout)
        return 503, {}

    svc = ThreatIntelligenceService(
        adapters=[
            UrlhausAdapter(http_call=down),
            VirusTotalAdapter(api_key="k", http_call=down),
        ]
    )
    agent = ThreatIntelligenceAgent(service=svc)

    state = OrchestratorState(
        task_id="intel-outage-1",
        user_id="bob-2",
        modality="url",
        sanitized_payload="https://example.com/",
    )
    report, updated = asyncio.run(
        run_website_scan_workflow(state, agents={"agent_7_threat_intel": agent})
    )
    assert updated.agent_statuses["AG-11"] == "unknown"
    assert NO_MATCH_IS_NOT_SAFE_NOTE in report.limitations
    assert any("http_error" in u for u in report.unknowns)


def test_missing_indicator_returns_unknown() -> None:
    pytest.importorskip("pydantic")
    from app.agents.orchestrator.schemas import OrchestratorState
    from app.agents.threat_intelligence import run_threat_intelligence_agent

    state = OrchestratorState(
        task_id="intel-empty",
        user_id="alice",
        modality="ai_prompt",
        sanitized_payload="just some plain prose without any domain or url",
    )
    finding = asyncio.run(run_threat_intelligence_agent(state))
    assert finding.status == "unknown"
    assert finding.risk_signal is None
    assert finding.confidence is None
