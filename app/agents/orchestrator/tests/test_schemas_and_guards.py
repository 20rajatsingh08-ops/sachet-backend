"""Unit tests for Master AI Orchestrator schemas, ExecutionGuard, and AG-01..AG-12 registry."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[4]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


def test_orchestrator_schemas_validate_and_preserve_uncertainty() -> None:
    pydantic = pytest.importorskip("pydantic")
    from app.agents.orchestrator.schemas import (
        MANUAL_ACTION_NOTICE,
        NO_GUARANTEE_LIMITATION,
        AgentFinding,
        EvidenceItem,
        FinalReportPayload,
        OrchestratorState,
        RiskSummary,
    )

    ev = EvidenceItem(
        id="ev-01",
        label="Lookalike host",
        detail="Homoglyph character detected in domain.",
        severity="high",
        source="AG-02",
        reliability="A",
    )
    finding = AgentFinding(
        agent_code="AG-02",
        status="complete",
        duration_ms=48,
        risk_signal=82.0,
        confidence=90.0,
        evidence_citations=[ev],
        unknowns=["WHOIS registrant redacted."],
        limitations=[NO_GUARANTEE_LIMITATION],
        summary="Suspicious homograph domain cues found.",
    )
    state = OrchestratorState(
        task_id="web_001",
        user_id="user-1",
        modality="url",
        sanitized_payload="https://example.com",
        agent_statuses={"AG-10": "complete", "AG-02": "complete"},
        findings=[finding],
        evidence_citations=[ev],
        unknowns=finding.unknowns,
    )
    summary = RiskSummary(
        risk_level="high",
        experimental_score=76.5,
        confidence_percent=90.0,
        confidence_band="high",
        trust_status="evidence-only",
    )
    report = FinalReportPayload(
        id="rpt-001",
        task_id=state.task_id,
        title="Website Scan Report",
        modality="url",
        target_preview="https://example.com",
        risk_summary=summary,
        confidence_percent=90.0,
        evidence_citations=[ev],
        unknowns=["WHOIS registrant redacted."],
        limitations=[NO_GUARANTEE_LIMITATION],
        recommendations=["Navigate using official bookmark."],
        agent_trace=[finding],
    )
    assert report.manual_action_notice == MANUAL_ACTION_NOTICE
    assert report.risk_summary.risk_level == "high"
    assert report.confidence_percent == 90.0
    assert report.unknowns and report.limitations and report.evidence_citations

    # Reject invalid modality or agent code.
    with pytest.raises(pydantic.ValidationError):
        OrchestratorState(task_id="t1", user_id="u1", modality="invalid_kind")  # type: ignore[arg-type]
    with pytest.raises(pydantic.ValidationError):
        AgentFinding(agent_code="AG-99", status="complete", summary="Bad code")

    # Unknown/failed findings MUST NOT set risk_signal=0 or omit unknowns/limitations.
    with pytest.raises(pydantic.ValidationError):
        AgentFinding(
            agent_code="AG-02",
            status="unknown",
            risk_signal=0.0,
            unknowns=["Host unreachable"],
            summary="Should fail validation.",
        )
    with pytest.raises(pydantic.ValidationError):
        AgentFinding(
            agent_code="AG-02",
            status="failed",
            risk_signal=None,
            summary="Missing unknown/limitation rationale.",
        )

    # Unknown risk_level cannot carry trust_status='verified'.
    with pytest.raises(pydantic.ValidationError):
        RiskSummary(risk_level="unknown", trust_status="verified")


def test_execution_guard_ssrf_blocks_and_preserves_unknown() -> None:
    pytest.importorskip("pydantic")
    from app.agents.orchestrator.tools import ExecutionGuard, UnsafeNetworkError

    guard = ExecutionGuard()

    blocked_urls = (
        "https://169.254.169.254/latest/meta-data/",
        "http://127.0.0.1:8080/internal",
        "http://localhost:8000/health",
        "https://admin-panel.internal/settings",
        "file:///etc/passwd",
        "ftp://example.com/data",
    )
    for url in blocked_urls:
        with pytest.raises(UnsafeNetworkError):
            guard.validate_network_target(url)

        normalized, finding = guard.check_url_or_unknown("AG-02", url, duration_ms=12)
        assert normalized is None
        assert finding is not None
        assert finding.status == "unknown"
        assert finding.risk_signal is None
        assert finding.confidence is None
        assert finding.unknowns and finding.limitations


def test_execution_guard_human_approval_gate_and_failed_finding() -> None:
    pytest.importorskip("pydantic")
    from app.agents.orchestrator.tools import ExecutionGuard, HumanApprovalRequiredError

    guard = ExecutionGuard()

    # Sensitive actions without explicit approval MUST be blocked.
    for action in ("account_reset", "email_delete", "payment_reversal", "external_block"):
        with pytest.raises(HumanApprovalRequiredError):
            guard.require_human_approval(action, approved=False)
        with pytest.raises(HumanApprovalRequiredError):
            guard.require_human_approval(action, approved=True, approver_id=None)

    ok = guard.require_human_approval("account_reset", approved=True, approver_id="analyst-42")
    assert ok["approved"] is True
    assert ok["approverId"] == "analyst-42"

    # Non-sensitive read action allowed without approval gate.
    read_ok = guard.require_human_approval("format_report")
    assert read_ok["sensitive"] is False

    # Failed finding preserves explicit failed state and scrubs raw secrets.
    secret = "sk-live-1234567890abcdefghijklmnop"
    failed = guard.make_failed_finding("AG-11", RuntimeError(f"API error with {secret}"))
    assert failed.status == "failed"
    assert failed.risk_signal is None
    assert secret not in failed.summary
    assert all(secret not in item for item in failed.unknowns)


def test_agent_registry_completeness_and_free_mode_planning() -> None:
    pytest.importorskip("pydantic")
    from app.agents.orchestrator.service import (
        AGENT_REGISTRY,
        can_run_agent,
        get_agent_spec,
        list_agents_for_modality,
        plan_pipeline,
    )

    expected_codes = {f"AG-{i:02d}" for i in range(1, 13)}
    assert set(AGENT_REGISTRY.keys()) == expected_codes

    for code in expected_codes:
        spec = get_agent_spec(code)
        assert spec.timeout_ms > 0
        assert spec.non_goals

    with pytest.raises(KeyError):
        get_agent_spec("AG-99")

    # Every modality starts with AG-10 (Privacy Redactor) and ends with AG-12 (Verdict Composer).
    for mod in ("url", "email", "sms", "media", "document", "ai_prompt"):
        chain = list_agents_for_modality(mod)  # type: ignore[arg-type]
        assert chain[0].code == "AG-10"
        assert chain[-1].code == "AG-12"

    # Free mode without external LLM defers AG-01 cleanly.
    runnable, skipped = plan_pipeline("email", budget_mode="free", external_llm_enabled=False)
    assert any(s.code == "AG-01" for s, _ in skipped)
    assert any(s.code == "AG-10" for s in runnable)
    assert any(s.code == "AG-12" for s in runnable)

    # Unavailable worker defers media agents cleanly.
    ok_media, reason = can_run_agent("AG-06", modality="media", workers_available=False)
    assert ok_media is False
    assert "worker" in reason.lower()
