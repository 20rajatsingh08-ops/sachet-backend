"""Unit tests for Agent 6 (AI Platform Privacy Advisor) Phase 1 tools and service."""

from __future__ import annotations

import asyncio
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[4]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


def test_policy_diff_source_dates_and_consumer_vs_enterprise() -> None:
    pytest.importorskip("pydantic")
    from app.agents.ai_platform_advisor import (
        NEVER_100_SAFE_NOTE,
        AiPlatformAdvisorService,
        PlatformPolicyQuery,
    )

    svc = AiPlatformAdvisorService()
    out = svc.analyze(
        PlatformPolicyQuery(
            task_id="adv-1",
            platform_name="consumer-chat-optout",
            tier="consumer",
            data_sensitivity="high",
            task_summary="Analyze customer contracts",
            compare_with="enterprise-api-zdr",
        )
    )
    assert out.status == "complete"
    assert out.never_100_percent_safe is True
    assert NEVER_100_SAFE_NOTE in out.limitations
    assert out.risk_signal is not None and out.risk_signal >= 75.0
    assert len(out.diffs) == 6
    dims = {d.dimension for d in out.diffs}
    assert {
        "tier",
        "data_retention",
        "training_usage",
        "opt_out_controls",
        "deletion_policy",
        "uploaded_file_handling",
    } == dims
    assert all(ev.source_date == "2026-Q4" for ev in out.policy_evidence)
    assert any("zero-retention" in alt.lower() or "local" in alt.lower() for alt in out.recommended_alternatives)


def test_missing_source_unknown_and_ssrf_blocked_fetch() -> None:
    pytest.importorskip("pydantic")
    from app.agents.ai_platform_advisor import (
        AiPlatformAdvisorService,
        PlatformPolicyQuery,
        fetch_and_parse_official_policy,
    )

    svc = AiPlatformAdvisorService()
    unknown = svc.analyze(
        PlatformPolicyQuery(
            task_id="adv-unk-1",
            platform_name="obscure-mystery-llm",
            tier="consumer",
            data_sensitivity="high",
        )
    )
    assert unknown.status == "unknown"
    assert unknown.never_100_percent_safe is True
    assert unknown.risk_signal is None
    assert unknown.confidence is None
    assert unknown.unknowns

    # SSRF fetch blocked cleanly.
    chunks, err = asyncio.run(
        fetch_and_parse_official_policy(
            "http://169.254.169.254/latest/meta-data/",
            platform_id="evil",
            name="Evil",
            source_date="2026-12-01",
        )
    )
    assert chunks == []
    assert err is not None and "ssrf" in err.lower()
