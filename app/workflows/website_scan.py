"""Website Scan LangGraph subgraph: Agent 1 + Agent 7 -> Agent 9 -> Agent 10."""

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
from app.agents.orchestrator.tools import ExecutionGuard
from app.workflows.contracts import (
    CallableAgentAdapter,
    SpecialistAgentProtocol,
    WorkflowGraphSpec,
    build_final_report,
    deduplicate_evidence,
    merge_findings_into_state,
    run_parallel_slots,
    score_risk_from_findings,
)

WEBSITE_WORKFLOW_SPEC = WorkflowGraphSpec(
    name="website_scan",
    modality="url",
    parallel_slots=("agent_1_url_intel", "agent_7_threat_intel"),
    sequential_slots=("deduplicate_evidence", "agent_9_risk_assessment", "agent_10_explanation"),
    edges=(
        ("START", "agent_1_url_intel"),
        ("START", "agent_7_threat_intel"),
        ("agent_1_url_intel", "deduplicate_evidence"),
        ("agent_7_threat_intel", "deduplicate_evidence"),
        ("deduplicate_evidence", "agent_9_risk_assessment"),
        ("agent_9_risk_assessment", "agent_10_explanation"),
        ("agent_10_explanation", "END"),
    ),
)


async def _stub_url_intel(state: OrchestratorState) -> AgentFinding:
    guard = ExecutionGuard()
    normalized, blocked = guard.check_url_or_unknown("AG-02", state.sanitized_payload, duration_ms=5)
    if blocked is not None:
        return blocked
    is_phish = any(tok in (normalized or "").lower() for tok in ("micros0ft", "verify-auth", "bit.ly"))
    return AgentFinding(
        agent_code="AG-02",
        status="complete",
        duration_ms=5,
        risk_signal=82.0 if is_phish else 12.0,
        confidence=84.0,
        evidence_citations=[
            EvidenceItem(
                id=f"ev-{state.task_id}-url",
                label="Lookalike domain check",
                detail="Checked URL normalization and suspicious tokens; HTTPS alone != safe.",
                severity="high" if is_phish else "low",
                source="AG-02",
                reliability="B",
            )
        ],
        unknowns=["Full redirect detonation requires isolated sandbox worker."],
        limitations=["HTTPS alone does not prove trustworthiness.", NO_GUARANTEE_LIMITATION],
        summary="Lookalike phishing cues detected." if is_phish else "No immediate URL heuristic cue.",
    )


async def _stub_threat_intel(state: OrchestratorState) -> AgentFinding:
    return AgentFinding(
        agent_code="AG-11",
        status="unknown",
        duration_ms=3,
        risk_signal=None,
        confidence=None,
        evidence_citations=[],
        unknowns=[f"No live IOC hit retrieved for task {state.task_id} (no match != safe)."],
        limitations=["Absence of a threat-intel match never proves safety.", NO_GUARANTEE_LIMITATION],
        summary="Threat-intel cache returned no definitive hit.",
    )


def default_website_agents() -> dict[str, SpecialistAgentProtocol]:
    return {
        "agent_1_url_intel": CallableAgentAdapter("AG-02", _stub_url_intel),
        "agent_7_threat_intel": CallableAgentAdapter("AG-11", _stub_threat_intel),
    }


async def run_website_scan_workflow(
    state: OrchestratorState,
    *,
    agents: Mapping[str, SpecialistAgentProtocol] | None = None,
) -> tuple[FinalReportPayload, OrchestratorState]:
    """Execute Agent 1 + Agent 7 -> dedupe -> Agent 9 -> Agent 10."""
    registry = dict(default_website_agents())
    if agents:
        registry.update(agents)

    findings = await run_parallel_slots(state, registry, WEBSITE_WORKFLOW_SPEC.parallel_slots)
    merge_findings_into_state(state, findings)
    deduped = deduplicate_evidence(state.evidence_citations)
    state.evidence_citations = deduped

    risk_summary = score_risk_from_findings(state.findings, deduped)
    explanation = AgentFinding(
        agent_code="AG-12",
        status="complete",
        duration_ms=2,
        risk_signal=None,
        confidence=risk_summary.confidence_percent,
        unknowns=[],
        limitations=["HTTPS alone does not prove trustworthiness.", NO_GUARANTEE_LIMITATION],
        summary=f"Website assessment finished with risk_level='{risk_summary.risk_level}'.",
    )
    recs = (
        ["Avoid entering credentials; navigate via an official bookmark."]
        if risk_summary.risk_level in {"high", "critical"}
        else ["Verify the exact domain spelling before signing in."]
    )
    report = build_final_report(
        state=state,
        title="Website Security Report",
        risk_summary=risk_summary,
        explanation_finding=explanation,
        recommendations=recs,
    )
    return report, state


def build_website_langgraph() -> Any:
    """Compile the Website scan subgraph using LangGraph when installed."""
    from langgraph.graph import END, START, StateGraph  # type: ignore[import-not-found]

    graph = StateGraph(dict)

    async def node_run(payload: dict[str, Any]) -> dict[str, Any]:
        report, updated = await run_website_scan_workflow(payload["state"], agents=payload.get("agents"))
        return {"report": report, "state": updated}

    graph.add_node("website_subgraph", node_run)
    graph.add_edge(START, "website_subgraph")
    graph.add_edge("website_subgraph", END)
    return graph.compile()
