"""Tests for LLM gateway circuit breaker, fallback, budget caps, and telemetry metrics."""

from __future__ import annotations

from fastapi.testclient import TestClient

from app.core.security import AuthenticatedUser, get_current_user
from app.core.telemetry import telemetry_tracer
from app.integrations.llm_gateway import (
    BudgetGuardConfig,
    CircuitBreaker,
    LLMGateway,
    LLMRequest,
    ProviderRawOutput,
)
from app.main import app


class _AlwaysFailProvider:
    name = "flaky_primary"
    model = "m-flaky"

    def __init__(self) -> None:
        self.calls = 0

    def generate(self, **kwargs):  # type: ignore[no-untyped-def]
        _ = kwargs
        self.calls += 1
        raise TimeoutError("Provider timed out")


class _ExpensiveProvider:
    name = "expensive_provider"
    model = "m-exp"

    def generate(self, **kwargs):  # type: ignore[no-untyped-def]
        _ = kwargs
        return ProviderRawOutput(
            provider=self.name,
            model=self.model,
            text="ok",
            input_tokens=1000,
            output_tokens=1000,
            cost_per_1k_input_usd=0.05,
            cost_per_1k_output_usd=0.05,
        )


def test_circuit_breaker_trips_and_activates_deterministic_fallback() -> None:
    flaky = _AlwaysFailProvider()
    breaker = CircuitBreaker(failure_threshold=2, recovery_timeout_seconds=60.0)
    gw = LLMGateway(
        [flaky],
        circuit_breaker=breaker,
        max_retries_per_provider=0,
        backoff_seconds=0.0,
        deterministic_fallback_on_failure=True,
    )

    # First two calls fail and trip the breaker.
    r1 = gw.invoke(LLMRequest(system_prompt="s", user_prompt="u1", expect_json=True))
    assert r1.partial_analysis is True
    assert r1.fallback_used is True
    assert len(r1.unknowns) >= 1

    r2 = gw.invoke(LLMRequest(system_prompt="s", user_prompt="u2", expect_json=True))
    assert r2.partial_analysis is True
    assert flaky.calls == 2
    assert breaker.is_open("flaky_primary") is True

    # Third call must skip flaky provider immediately (calls stays 2).
    r3 = gw.invoke(LLMRequest(system_prompt="s", user_prompt="u3"))
    assert flaky.calls == 2
    assert r3.partial_analysis is True
    assert "CircuitOpen" in r3.unknowns[0]


def test_budget_cap_triggers_partial_analysis_degradation() -> None:
    gw = LLMGateway(
        [_ExpensiveProvider()],
        budget=BudgetGuardConfig(
            max_tokens_per_scan=100,
            max_cost_per_scan_usd=0.01,
            max_daily_tokens=500,
            max_daily_cost_usd=0.05,
        ),
        deterministic_fallback_on_failure=True,
    )

    # Exceeds per-scan token cap (max_tokens=200 > 100) -> degraded without calling provider.
    resp = gw.invoke(LLMRequest(system_prompt="s", user_prompt="u", max_tokens=200))
    assert resp.partial_analysis is True
    assert resp.fallback_used is True
    assert "budget cap" in resp.unknowns[0].lower()

    # Exceeds per-scan cost cap ($0.10 > $0.01) -> degraded cleanly.
    resp_cost = gw.invoke(LLMRequest(system_prompt="s", user_prompt="u", max_tokens=50))
    assert resp_cost.partial_analysis is True
    assert "cost cap" in resp_cost.unknowns[0].lower()


def test_telemetry_metrics_surfaced_in_dashboard() -> None:
    telemetry_tracer.record_cache_lookup(True)
    telemetry_tracer.record_cache_lookup(False)
    telemetry_tracer.record_provider_call(
        latency_ms=12.5,
        fallback_used=False,
        estimated_cost_usd=0.0004,
    )

    summary = telemetry_tracer.get_summary_metrics()
    assert summary["cache_hits"] >= 1
    assert summary["cache_misses"] >= 1
    assert 0.0 <= float(summary["cache_hit_ratio"]) <= 1.0
    assert float(summary["avg_provider_latency_ms"]) >= 0.0
    assert float(summary["total_estimated_cost_usd"]) >= 0.0004

    app.dependency_overrides[get_current_user] = lambda: AuthenticatedUser(
        user_id="dash-tele-user",
        email="tele@example.com",
        role="analyst",
        workspace_id="ws-1",
        raw_claims_sub="dash-tele-user",
    )
    try:
        client = TestClient(app)
        resp = client.get("/api/v1/dashboard")
        assert resp.status_code == 200
        data = resp.json()
        assert "telemetry" in data
        assert "cache_hit_ratio" in data["telemetry"]
        assert "fallback_count" in data["telemetry"]
    finally:
        app.dependency_overrides.pop(get_current_user, None)
