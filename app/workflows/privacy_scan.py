"""AI Prompt Privacy Scan subgraph: Agent 5 (redaction-first) -> optional Agent 6 -> 9 -> 10."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from app.agents.orchestrator.schemas import (
    NO_GUARANTEE_LIMITATION,
    AgentFinding,
    EvidenceItem,
    FinalReportPayload,
    OrchestratorState,
)
from app.services.redaction_guard import redaction_guard
from app.workflows.contracts import (
    CallableAgentAdapter,
    SpecialistAgentProtocol,
    WorkflowGraphSpec,
    build_final_report,
    deduplicate_evidence,
    merge_findings_into_state,
    score_risk_from_findings,
)

PRIVACY_WORKFLOW_SPEC = WorkflowGraphSpec(
    name="privacy_scan",
    modality="ai_prompt",
    parallel_slots=(),
    sequential_slots=(
        "agent_5_privacy_guardian",
        "agent_6_ai_advisor",
        "deduplicate_evidence",
        "agent_9_risk_assessment",
        "agent_10_explanation",
    ),
    edges=(
        ("START", "agent_5_privacy_guardian"),
        ("agent_5_privacy_guardian", "agent_6_ai_advisor"),
        ("agent_5_privacy_guardian", "deduplicate_evidence"),
        ("agent_6_ai_advisor", "deduplicate_evidence"),
        ("deduplicate_evidence", "agent_9_risk_assessment"),
        ("agent_9_risk_assessment", "agent_10_explanation"),
        ("agent_10_explanation", "END"),
    ),
)

NO_SAFE_AI_PLATFORM_LIMITATION = (
    "No AI platform is 100% safe; review official retention and opt-out terms before sharing data."
)


async def _stub_privacy_guardian(state: OrchestratorState) -> AgentFinding:
    res = redaction_guard.redact(state.sanitized_payload)
    # Overwrite state.sanitized_payload immediately so downstream Agent 6 NEVER sees raw secrets.
    state.sanitized_payload = res.sanitized_text
    state.metadata["redacted_count"] = res.total_count
    state.metadata["redaction_categories"] = ",".join(res.categories)

    ev = (
        [
            EvidenceItem(
                id=f"ev-{state.task_id}-pii",
                label="Sensitive data redacted",
                detail=f"Masked {res.total_count} item(s) across categories: {', '.join(res.categories)}.",
                severity="high" if any(c in {"api_key", "credential", "ssn", "card"} for c in res.categories) else "medium",
                source="AG-10",
                reliability="A",
            )
        ]
        if res.redacted
        else []
    )
    return AgentFinding(
        agent_code="AG-10",
        status="complete",
        duration_ms=2,
        risk_signal=78.0 if res.redacted else 8.0,
        confidence=92.0,
        evidence_citations=ev,
        unknowns=[],
        limitations=["Automated pattern redaction may miss novel proprietary identifiers."],
        summary=(
            f"Redacted {res.total_count} sensitive span(s) before external advisor analysis."
            if res.redacted
            else "No common secret or PII patterns detected in prompt."
        ),
    )


async def _stub_ai_advisor(state: OrchestratorState) -> AgentFinding:
    platform_id = str(state.metadata.get("platform_id", "")).strip()
    redaction_guard.assert_no_raw_secrets(state.sanitized_payload)
    return AgentFinding(
        agent_code="AG-08",
        status="complete",
        duration_ms=4,
        risk_signal=45.0 if int(state.metadata.get("redacted_count", 0)) > 0 else 15.0,
        confidence=75.0,
        evidence_citations=[
            EvidenceItem(
                id=f"ev-{state.task_id}-policy",
                label="Platform policy guidance",
                detail=f"Evaluated redacted prompt against policy snapshot for '{platform_id}'.",
                severity="medium" if int(state.metadata.get("redacted_count", 0)) > 0 else "low",
                source="AG-08",
                reliability="B",
            )
        ],
        unknowns=["Confirm current workspace retention toggle in vendor admin settings."],
        limitations=[NO_SAFE_AI_PLATFORM_LIMITATION, NO_GUARANTEE_LIMITATION],
        summary=f"Privacy advisor reviewed redacted prompt for platform '{platform_id}'.",
    )


def default_privacy_agents() -> dict[str, SpecialistAgentProtocol]:
    return {
        "agent_5_privacy_guardian": CallableAgentAdapter("AG-10", _stub_privacy_guardian),
        "agent_6_ai_advisor": CallableAgentAdapter("AG-08", _stub_ai_advisor),
    }


async def run_privacy_scan_workflow(
    state: OrchestratorState,
    *,
    agents: Mapping[str, SpecialistAgentProtocol] | None = None,
) -> tuple[FinalReportPayload, OrchestratorState]:
    """Execute Agent 5 strictly first, conditional Agent 6 (redacted only), then 9 -> 10."""
    registry = dict(default_privacy_agents())
    if agents:
        registry.update(agents)

    # Mandatory redaction-first step (runs synchronously before Agent 6 is ever invoked).
    ag5_finding = await registry["agent_5_privacy_guardian"].execute(state)
    findings: list[AgentFinding] = [ag5_finding]

    # Defense in depth: guarantee no raw secrets survive even if a custom Agent 5 stub forgot to scrub.
    enforced = redaction_guard.redact(state.sanitized_payload)
    state.sanitized_payload = enforced.sanitized_text

    platform_selected = bool(str(state.metadata.get("platform_id", "")).strip())
    if platform_selected:
        ag6_finding = await registry["agent_6_ai_advisor"].execute(state)
        findings.append(ag6_finding)
    else:
        findings.append(
            AgentFinding(
                agent_code="AG-08",
                status="skipped",
                duration_ms=0,
                risk_signal=None,
                confidence=None,
                unknowns=["No target AI platform selected; policy advisor skipped."],
                limitations=[NO_SAFE_AI_PLATFORM_LIMITATION],
                summary="Skipped Agent 6 because no target AI platform was specified.",
            )
        )

    merge_findings_into_state(state, findings)
    deduped = deduplicate_evidence(state.evidence_citations)
    state.evidence_citations = deduped
    if NO_SAFE_AI_PLATFORM_LIMITATION not in state.limitations:
        state.limitations.append(NO_SAFE_AI_PLATFORM_LIMITATION)

    risk_summary = score_risk_from_findings(state.findings, deduped)
    explanation = AgentFinding(
        agent_code="AG-12",
        status="complete",
        duration_ms=2,
        risk_signal=None,
        confidence=risk_summary.confidence_percent,
        unknowns=[],
        limitations=[NO_SAFE_AI_PLATFORM_LIMITATION, NO_GUARANTEE_LIMITATION],
        summary=f"AI prompt privacy check complete (risk_level='{risk_summary.risk_level}').",
    )
    recs = (
        ["Use only the redacted prompt and confirm zero-retention settings before pasting."]
        if int(state.metadata.get("redacted_count", 0)) > 0
        else ["Double-check proprietary context manually before sending to any external AI."]
    )
    report = build_final_report(
        state=state,
        title="AI Prompt Privacy Report",
        risk_summary=risk_summary,
        explanation_finding=explanation,
        recommendations=recs,
    )
    return report, state


def build_privacy_langgraph() -> Any:
    """Compile the Privacy scan subgraph using LangGraph when installed."""
    from langgraph.graph import END, START, StateGraph  # type: ignore[import-not-found]

    graph = StateGraph(dict)

    async def node_run(payload: dict[str, Any]) -> dict[str, Any]:
        report, updated = await run_privacy_scan_workflow(payload["state"], agents=payload.get("agents"))
        return {"report": report, "state": updated}

    graph.add_node("privacy_subgraph", node_run)
    graph.add_edge(START, "privacy_subgraph")
    graph.add_edge("privacy_subgraph", END)
    return graph.compile()
