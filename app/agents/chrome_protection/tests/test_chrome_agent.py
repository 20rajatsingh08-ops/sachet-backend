"""Integration tests for Agent 12 (Chrome Protection) node, timeouts, and 12-agent registry."""

from __future__ import annotations

import asyncio
import sys
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[4]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


def test_safe_lookalike_cache_hit_and_minimal_permissions() -> None:
    pytest.importorskip("pydantic")
    from app.agents.chrome_protection import (
        CHROME_PRIVACY_NOTICE,
        ChromeProtectionAgent,
        ChromeProtectionService,
        run_chrome_protection_agent,
    )
    from app.agents.orchestrator.schemas import OrchestratorState
    from app.integrations.redis_client import InMemoryCacheClient
    from app.workflows.chrome_protection import run_chrome_protection_workflow

    cache = InMemoryCacheClient()
    svc = ChromeProtectionService(cache=cache)

    # 1. Safe / unflagged URL -> unknown (no match != safe).
    safe_state = OrchestratorState(
        task_id="chr-safe-1",
        user_id="alice",
        modality="url",
        sanitized_payload="https://example.com/",
    )
    f_safe, r_safe = asyncio.run(run_chrome_protection_agent(safe_state, service=svc))
    assert f_safe.agent_code == "AG-12"
    assert f_safe.status == "unknown"
    assert f_safe.risk_signal is None
    assert r_safe.risk_level == "unknown"
    assert r_safe.cached is False

    # 2. Lookalike phishing URL + subsequent cache hit.
    phish_state = OrchestratorState(
        task_id="chr-phish-1",
        user_id="alice",
        modality="url",
        sanitized_payload="https://micros0ft.com/login",
    )
    f_phish, r_phish = asyncio.run(run_chrome_protection_agent(phish_state, service=svc))
    assert f_phish.status == "complete"
    assert f_phish.risk_signal == 90.0
    assert r_phish.lookalike_target == "microsoft.com"
    assert r_phish.cached is False

    _, r_cached = asyncio.run(run_chrome_protection_agent(phish_state, service=svc))
    assert r_cached.cached is True

    # 3. Minimal-permission contract.
    cfg = svc.get_settings("alice")
    assert cfg.minimum_permissions is True
    assert cfg.granted_scopes == ["activeTab", "storage", "declarativeNetRequest"]

    # 4. Workflow subgraph integration with forbidden field stripping.
    wf_state = OrchestratorState(
        task_id="chr-wf-1",
        user_id="alice",
        modality="url",
        sanitized_payload="https://micros0ft.com/login",
        metadata={"password": "must-be-stripped"},
    )
    report, updated = asyncio.run(
        run_chrome_protection_workflow(
            wf_state,
            agents={"agent_12_chrome_protection": ChromeProtectionAgent(service=svc)},
            skip_intel_on_cache_hit=True,
        )
    )
    assert "password" not in updated.metadata
    assert report.risk_summary.risk_level == "critical"
    assert CHROME_PRIVACY_NOTICE in report.limitations


def test_backend_timeout_graceful_unknown_and_all_12_agents_registered() -> None:
    pytest.importorskip("pydantic")
    from app.agents.chrome_protection import run_chrome_protection_agent
    from app.agents.orchestrator.schemas import OrchestratorState
    from app.agents.orchestrator.service import AGENT_REGISTRY

    class SlowService:
        def check_url(self, user_id, req):  # type: ignore[no-untyped-def]
            _ = (user_id, req)
            time.sleep(0.35)
            raise AssertionError("Should have timed out first")

    state = OrchestratorState(
        task_id="chr-to-1",
        user_id="alice",
        modality="url",
        sanitized_payload="https://example.com",
    )
    finding, resp = asyncio.run(
        run_chrome_protection_agent(
            state,
            service=SlowService(),  # type: ignore[arg-type]
            latency_budget_s=0.05,
        )
    )
    assert finding.status == "unknown"
    assert finding.risk_signal is None
    assert finding.confidence is None
    assert resp.risk_level == "unknown"
    assert "timed out" in finding.summary.lower() or "budget" in finding.summary.lower()

    # Confirm all 12 specialized agents (AG-01 through AG-12) are registered.
    expected_codes = {f"AG-{i:02d}" for i in range(1, 13)}
    assert set(AGENT_REGISTRY.keys()) == expected_codes
