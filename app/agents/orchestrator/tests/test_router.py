"""Tests for Master AI Orchestrator router, parallel fan-out, and failure propagation."""

from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[4]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


def test_modality_classification_all_six_modalities_and_llm_fallback() -> None:
    pytest.importorskip("pydantic")
    from app.agents.orchestrator.agent import classify_modality
    from app.integrations.llm_gateway import LLMGateway, ProviderRawOutput

    assert classify_modality("https://example.com/login")[0] == "url"
    assert (
        classify_modality("From: a@b.com\nSubject: Invoice\nBody text")[0]
        == "email"
    )
    assert classify_modality("URGENT parcel customs link bit.ly/x OTP")[0] == "sms"
    assert classify_modality("binary", {"mime_type": "video/mp4"})[0] == "media"
    assert classify_modality("doc", {"filename": "report.pdf"})[0] == "document"
    assert classify_modality("Summarize my quarterly planning notes")[0] == "ai_prompt"

    # Ambiguous input uses optional low-cost LLM fallback.
    class FakeLLM:
        name = "fake"
        model = "m"

        def generate(self, **kwargs):  # type: ignore[no-untyped-def]
            _ = kwargs
            return ProviderRawOutput(
                provider="fake",
                model="m",
                text=json.dumps({"modality": "document", "confidence": "moderate", "rationale": "doc"}),
            )

    modality, reason = classify_modality("", {}, llm_gateway=LLMGateway([FakeLLM()]))
    assert modality == "document"
    assert reason == "llm_fallback"


def test_parallel_fan_out_ordering_and_idempotent_run_ids() -> None:
    pytest.importorskip("pydantic")
    from app.agents.orchestrator.agent import MasterOrchestrator, make_idempotent_run_id
    from app.agents.orchestrator.schemas import AgentFinding

    assert make_idempotent_run_id("t1", "AG-02") == make_idempotent_run_id("t1", "AG-02")
    assert make_idempotent_run_id("t1", "AG-02") != make_idempotent_run_id("t2", "AG-02")

    events_seen: list[dict[str, object]] = []
    started_specialists: set[str] = set()
    both_started = asyncio.Event()

    async def ag02_exec(state, spec):  # type: ignore[no-untyped-def]
        _ = (state, spec)
        started_specialists.add("AG-02")
        if {"AG-02", "AG-11"}.issubset(started_specialists):
            both_started.set()
        await asyncio.wait_for(both_started.wait(), timeout=1.0)
        return AgentFinding(
            agent_code="AG-02",
            status="complete",
            risk_signal=20.0,
            confidence=85.0,
            summary="URL checked concurrently.",
        )

    async def ag11_exec(state, spec):  # type: ignore[no-untyped-def]
        _ = (state, spec)
        started_specialists.add("AG-11")
        if {"AG-02", "AG-11"}.issubset(started_specialists):
            both_started.set()
        await asyncio.wait_for(both_started.wait(), timeout=1.0)
        return AgentFinding(
            agent_code="AG-11",
            status="complete",
            risk_signal=15.0,
            confidence=80.0,
            summary="Intel checked concurrently.",
        )

    orchestrator = MasterOrchestrator(
        executors={"AG-02": ag02_exec, "AG-11": ag11_exec},
        emitter=events_seen.append,
    )
    report, state, events = asyncio.run(
        orchestrator.run(
            task_id="task-parallel-1",
            user_id="user-1",
            raw_input="https://example.com?token=sk-live-1234567890abcdefghijklmnop",
        )
    )

    # AG-10 runs first, specialists run concurrently, AG-12 finishes last.
    codes = [f.agent_code for f in state.findings]
    assert codes[0] == "AG-10"
    assert set(codes[1:3]) == {"AG-02", "AG-11"}
    assert codes[-1] == "AG-12"
    assert both_started.is_set() is True

    # Zero raw secrets in events or report preview.
    assert "sk-live-1234567890abcdefghijklmnop" not in json.dumps(events)
    assert "sk-live-1234567890abcdefghijklmnop" not in report.target_preview
    assert len(events_seen) == len(events)


def test_partial_agent_failure_and_timeout_propagation() -> None:
    pytest.importorskip("pydantic")
    from app.agents.orchestrator.agent import MasterOrchestrator
    from app.agents.orchestrator.schemas import AgentFinding

    async def failing_exec(state, spec):  # type: ignore[no-untyped-def]
        _ = (state, spec)
        raise RuntimeError("Upstream feed down sk-live-1234567890abcdefghijklmnop")

    async def slow_exec(state, spec):  # type: ignore[no-untyped-def]
        _ = (state, spec)
        await asyncio.sleep(0.5)
        return AgentFinding(agent_code="AG-02", status="complete", summary="too slow")

    async def healthy_exec(state, spec):  # type: ignore[no-untyped-def]
        _ = (state, spec)
        return AgentFinding(
            agent_code="AG-09",
            status="complete",
            risk_signal=85.0,
            confidence=88.0,
            summary="Exposed credential indicator found.",
        )

    orchestrator = MasterOrchestrator(
        executors={"AG-11": failing_exec, "AG-02": slow_exec, "AG-09": healthy_exec},
        budget_mode="free",
        external_llm_enabled=False,
        max_retries_per_agent=0,
        timeout_override_s=0.05,
    )
    report, state, events = asyncio.run(
        orchestrator.run(
            task_id="task-partial-1",
            user_id="user-1",
            raw_input="From: alert@example.com\nSubject: Verify\nCheck urgently.",
        )
    )

    assert state.agent_statuses["AG-01"] == "skipped"  # free mode LLM deferred
    assert state.agent_statuses["AG-02"] == "unknown"  # timeout -> unknown
    assert state.agent_statuses["AG-11"] == "failed"  # exception -> failed
    assert state.agent_statuses["AG-09"] == "complete"  # sibling succeeded
    assert report.risk_summary.risk_level == "critical"
    assert state.human_approval_required is True
    assert state.errors
    assert "sk-live-1234567890abcdefghijklmnop" not in json.dumps(events)
