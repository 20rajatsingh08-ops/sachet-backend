"""LangGraph-compatible node for Agent 11 (Incident Response)."""

from __future__ import annotations

import time
from typing import Any

from app.agents.incident_response.schemas import (
    ZERO_AUTO_EXECUTION_NOTE,
    IncidentInput,
    IncidentResponseOutput,
    IncidentSeverity,
    IncidentType,
)
from app.agents.incident_response.service import (
    IncidentRepositoryProtocol,
    IncidentResponseService,
)
from app.agents.orchestrator.schemas import AgentFinding, EvidenceItem, OrchestratorState
from app.agents.orchestrator.tools import ExecutionGuard
from app.core.logging import scrub_text
from app.services.redaction_guard import redaction_guard

_VALID_TYPES: frozenset[str] = frozenset(
    {
        "suspicious_link",
        "exposed_password",
        "sensitive_doc_leak",
        "payment_scam",
        "impersonation",
        "account_recovery",
    }
)
_VALID_SEVERITIES: frozenset[str] = frozenset({"critical", "high", "medium", "low", "info"})


async def run_incident_response_agent(
    state: OrchestratorState,
    *,
    service: IncidentResponseService | None = None,
    repo: IncidentRepositoryProtocol | None = None,
) -> tuple[AgentFinding, IncidentResponseOutput | None]:
    """Attach tailored IncidentResponseOutput to OrchestratorState with human-approval gates."""
    guard = ExecutionGuard()
    active_service = service or IncidentResponseService()
    start = time.monotonic()

    raw_type = str(state.metadata.get("incident_type", "")).strip().lower()
    type_missing = raw_type not in _VALID_TYPES
    incident_type: IncidentType = (
        raw_type if not type_missing else "suspicious_link"  # type: ignore[assignment]
    )

    raw_sev = str(state.metadata.get("severity", "high")).strip().lower()
    severity: IncidentSeverity = (
        raw_sev if raw_sev in _VALID_SEVERITIES else "high"  # type: ignore[assignment]
    )

    sanitized_summary = redaction_guard.redact(state.sanitized_payload.strip()).sanitized_text
    linked_scan_id = str(state.metadata.get("linked_scan_id", "")).strip() or None
    affected_asset = str(state.metadata.get("affected_asset", "")).strip()

    try:
        output = active_service.generate_playbook(
            IncidentInput(
                task_id=state.task_id,
                user_id=state.user_id,
                incident_type=incident_type,
                severity=severity,
                linked_scan_id=linked_scan_id,
                summary=sanitized_summary,
                affected_asset=affected_asset,
                risk_findings=list(state.findings),
            ),
            repo=repo,
        )
    except Exception as exc:  # noqa: BLE001
        return (
            guard.make_failed_finding(
                "AG-09",
                exc,
                duration_ms=int((time.monotonic() - start) * 1000),
            ),
            None,
        )

    elapsed_ms = int((time.monotonic() - start) * 1000)

    unknowns = list(output.unknowns)
    if type_missing:
        unknowns.append(
            "Incident type not explicitly specified; defaulted to 'suspicious_link' manual checklist."
        )
    if not sanitized_summary:
        unknowns.append("Incident summary was empty; verify affected accounts and scope manually.")

    # Enforce human-approval flags and attach tailored output to OrchestratorState.
    state.human_approval_required = True
    state.metadata["auto_executed_actions"] = 0
    state.metadata["incident_id"] = output.incident_id
    state.metadata["incident_playbook_steps"] = len(output.playbook_steps)
    state.metadata["incident_response_summary"] = scrub_text(output.summary)
    for u in unknowns:
        if u not in state.unknowns:
            state.unknowns.append(u)
    if ZERO_AUTO_EXECUTION_NOTE not in state.limitations:
        state.limitations.append(ZERO_AUTO_EXECUTION_NOTE)

    incomplete = type_missing or not sanitized_summary
    evidence = [
        EvidenceItem(
            id=f"ev-{state.task_id}-pb-{s.step_number}",
            label=f"[{s.phase}] {s.title}",
            detail=s.action,
            severity="high" if severity in {"critical", "high"} else "medium",
            source="AG-09",
            reliability="A",
        )
        for s in output.playbook_steps
    ]

    finding = AgentFinding(
        agent_code="AG-09",
        status="unknown" if incomplete else "complete",
        duration_ms=elapsed_ms,
        risk_signal=None if incomplete else (85.0 if severity == "critical" else 72.0),
        confidence=None if incomplete else output.confidence,
        evidence_citations=evidence,
        unknowns=unknowns,
        limitations=[ZERO_AUTO_EXECUTION_NOTE],
        summary=scrub_text(output.summary),
    )
    return finding, output


class IncidentResponseAgent:
    """SpecialistAgentProtocol wrapper plugging Agent 11 cleanly into incident_response subgraph."""

    agent_code = "AG-09"

    def __init__(
        self,
        *,
        service: IncidentResponseService | None = None,
        repo: IncidentRepositoryProtocol | None = None,
    ) -> None:
        self._service = service or IncidentResponseService()
        self._repo = repo

    async def execute(self, state: OrchestratorState) -> AgentFinding:
        finding, _output = await run_incident_response_agent(
            state,
            service=self._service,
            repo=self._repo,
        )
        return finding


def as_langgraph_node(**kwargs: Any):  # type: ignore[no-untyped-def]
    """Return a LangGraph node callable expecting {'state': OrchestratorState}."""

    async def _node(payload: dict[str, Any]) -> dict[str, Any]:
        finding, output = await run_incident_response_agent(payload["state"], **kwargs)
        return {"finding": finding, "incident_response": output}

    return _node
