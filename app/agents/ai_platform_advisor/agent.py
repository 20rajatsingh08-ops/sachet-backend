"""LangGraph-compatible node for Agent 6 (AI Platform Privacy Advisor)."""

from __future__ import annotations

import time
import uuid
from datetime import datetime, timezone
from typing import Any, Protocol

from app.agents.ai_platform_advisor.schemas import (
    NEVER_100_SAFE_NOTE,
    PlatformPolicyQuery,
)
from app.agents.ai_platform_advisor.service import AiPlatformAdvisorService
from app.agents.orchestrator.schemas import AgentFinding, OrchestratorState
from app.agents.orchestrator.tools import ExecutionGuard
from app.services.redaction_guard import redaction_guard


class PolicyComparisonRepositoryProtocol(Protocol):
    """Repository hook mirroring ai_platform_comparisons table (user-scoped)."""

    def save_comparison(self, user_id: str, row: dict[str, Any]) -> None: ...


class InMemoryPolicyComparisonRepository:
    """User-scoped in-memory mirror of ai_platform_comparisons."""

    def __init__(self) -> None:
        self._rows: list[tuple[str, dict[str, Any]]] = []

    def save_comparison(self, user_id: str, row: dict[str, Any]) -> None:
        self._rows.append((user_id, dict(row)))

    def list_for_user(self, user_id: str, *, requester_id: str) -> list[dict[str, Any]]:
        if requester_id != user_id:
            raise PermissionError("Cross-user access to ai_platform_comparisons denied.")
        return [row for owner, row in self._rows if owner == user_id]


def _safe_uuid_str(raw: str) -> str:
    try:
        return str(uuid.UUID(raw))
    except ValueError:
        return str(uuid.uuid5(uuid.NAMESPACE_URL, f"cyberguard:{raw}"))


async def run_ai_platform_advisor_agent(
    state: OrchestratorState,
    *,
    service: AiPlatformAdvisorService | None = None,
    comparison_repo: PolicyComparisonRepositoryProtocol | None = None,
) -> AgentFinding:
    """Consume redacted context from Agent 5, compare policies, and persist comparison rows."""
    guard = ExecutionGuard()
    start = time.monotonic()

    platform_name = str(
        state.metadata.get("platform_id") or state.metadata.get("platform_name") or ""
    ).strip()
    if not platform_name:
        return AgentFinding(
            agent_code="AG-08",
            status="skipped",
            duration_ms=int((time.monotonic() - start) * 1000),
            risk_signal=None,
            confidence=None,
            evidence_citations=[],
            unknowns=["No target AI platform selected; privacy advisor skipped."],
            limitations=[NEVER_100_SAFE_NOTE],
            summary="Skipped Agent 6 because no target AI platform was specified.",
        )

    # Defense in depth: guarantee advisor consumes ONLY redacted context from Agent 5.
    redacted_task = redaction_guard.redact(state.sanitized_payload).sanitized_text
    state.sanitized_payload = redacted_task

    tier = str(state.metadata.get("platform_tier", "consumer")).lower()
    if tier not in {"consumer", "enterprise"}:
        tier = "consumer"
    sensitivity = str(state.metadata.get("data_sensitivity", "moderate")).lower()
    if sensitivity not in {"low", "moderate", "high", "restricted"}:
        sensitivity = "moderate"
    compare_with = str(state.metadata.get("compare_with", "")).strip() or None

    active_service = service or AiPlatformAdvisorService()
    try:
        output = active_service.analyze(
            PlatformPolicyQuery(
                task_id=state.task_id,
                platform_name=platform_name,
                tier=tier,  # type: ignore[arg-type]
                task_summary=redacted_task[:1500],
                data_sensitivity=sensitivity,  # type: ignore[arg-type]
                compare_with=compare_with,
            )
        )
    except Exception as exc:  # noqa: BLE001
        return guard.make_failed_finding(
            "AG-08",
            exc,
            duration_ms=int((time.monotonic() - start) * 1000),
        )

    elapsed_ms = int((time.monotonic() - start) * 1000)

    if comparison_repo is not None:
        selected_ids = list({c.platform_id for c in output.policy_evidence}) or [platform_name]
        if compare_with and compare_with not in selected_ids:
            selected_ids.append(compare_with)
        comparison_repo.save_comparison(
            state.user_id,
            {
                "id": _safe_uuid_str(f"{state.task_id}:comparison"),
                "user_id": _safe_uuid_str(state.user_id),
                "task_kind": "prompt_privacy_check",
                "sensitivity_level": sensitivity,
                "selected_policy_ids": selected_ids,
                "summary_note": redaction_guard.redact(output.summary).sanitized_text,
                "created_at": datetime.now(timezone.utc).isoformat(),
            },
        )

    limitations = list(output.limitations)
    if NEVER_100_SAFE_NOTE not in limitations:
        limitations.append(NEVER_100_SAFE_NOTE)

    if output.status in {"unknown", "failed"}:
        return AgentFinding(
            agent_code="AG-08",
            status=output.status,
            duration_ms=elapsed_ms,
            risk_signal=None,
            confidence=None,
            evidence_citations=output.evidence_citations,
            unknowns=output.unknowns or ["No verified policy snapshot available."],
            limitations=limitations,
            summary=output.summary,
        )

    return AgentFinding(
        agent_code="AG-08",
        status="complete",
        duration_ms=elapsed_ms,
        risk_signal=output.risk_signal,
        confidence=output.confidence,
        evidence_citations=output.evidence_citations,
        unknowns=output.unknowns,
        limitations=limitations,
        summary=output.summary,
    )


class AiPlatformAdvisorAgent:
    """SpecialistAgentProtocol wrapper plugging Agent 6 cleanly into privacy_scan subgraph."""

    agent_code = "AG-08"

    def __init__(
        self,
        *,
        service: AiPlatformAdvisorService | None = None,
        comparison_repo: PolicyComparisonRepositoryProtocol | None = None,
    ) -> None:
        self._service = service or AiPlatformAdvisorService()
        self._comparison_repo = comparison_repo

    async def execute(self, state: OrchestratorState) -> AgentFinding:
        return await run_ai_platform_advisor_agent(
            state,
            service=self._service,
            comparison_repo=self._comparison_repo,
        )


def as_langgraph_node(**kwargs: Any):  # type: ignore[no-untyped-def]
    """Return a LangGraph node callable expecting {'state': OrchestratorState}."""

    async def _node(payload: dict[str, Any]) -> dict[str, Any]:
        finding = await run_ai_platform_advisor_agent(payload["state"], **kwargs)
        return {"finding": finding}

    return _node
