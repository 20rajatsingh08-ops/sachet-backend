"""Media Scan LangGraph subgraph: Agent 4 (async/Celery hooks) -> Agent 9 -> Agent 10."""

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
from app.workflows.contracts import (
    CallableAgentAdapter,
    SpecialistAgentProtocol,
    StageHook,
    WorkflowGraphSpec,
    build_final_report,
    deduplicate_evidence,
    merge_findings_into_state,
    run_parallel_slots,
    score_risk_from_findings,
)

MEDIA_UNCERTAINTY_LIMITATION = (
    "No single model can definitively certify media as real or fake; corroborate independently."
)

MEDIA_WORKFLOW_SPEC = WorkflowGraphSpec(
    name="media_scan",
    modality="media",
    parallel_slots=("agent_4_media_authenticity",),
    sequential_slots=("deduplicate_evidence", "agent_9_risk_assessment", "agent_10_explanation"),
    edges=(
        ("START", "agent_4_media_authenticity"),
        ("agent_4_media_authenticity", "deduplicate_evidence"),
        ("deduplicate_evidence", "agent_9_risk_assessment"),
        ("agent_9_risk_assessment", "agent_10_explanation"),
        ("agent_10_explanation", "END"),
    ),
)


async def _stub_media_authenticity(state: OrchestratorState) -> AgentFinding:
    return AgentFinding(
        agent_code="AG-04",
        status="unknown",
        duration_ms=10,
        risk_signal=None,
        confidence=55.0,
        evidence_citations=[
            EvidenceItem(
                id=f"ev-{state.task_id}-media",
                label="Metadata/EXIF baseline",
                detail="Preliminary container screening complete; deep authenticity requires multi-signal review.",
                severity="unknown",
                source="AG-04",
                reliability="C",
            )
        ],
        unknowns=["Source provenance and C2PA signature chain unverified."],
        limitations=[MEDIA_UNCERTAINTY_LIMITATION, NO_GUARANTEE_LIMITATION],
        summary="Media authenticity cannot be conclusively determined from a single model.",
    )


def default_media_agents() -> dict[str, SpecialistAgentProtocol]:
    return {
        "agent_4_media_authenticity": CallableAgentAdapter("AG-04", _stub_media_authenticity),
    }


async def run_media_scan_workflow(
    state: OrchestratorState,
    *,
    agents: Mapping[str, SpecialistAgentProtocol] | None = None,
    on_stage: StageHook | None = None,
) -> tuple[FinalReportPayload, OrchestratorState]:
    """Execute Agent 4 (with Celery-friendly stage hooks) -> dedupe -> Agent 9 -> Agent 10."""
    registry = dict(default_media_agents())
    if agents:
        registry.update(agents)

    if on_stage:
        on_stage("intake", 15, "Media subgraph started isolated intake.")
        on_stage("metadata_check", 40, "Running metadata and container screening.")

    findings = await run_parallel_slots(state, registry, MEDIA_WORKFLOW_SPEC.parallel_slots)

    if on_stage:
        on_stage("uncertainty_calibration", 75, "Deduplicating evidence and calibrating uncertainty.")

    merge_findings_into_state(state, findings)
    deduped = deduplicate_evidence(state.evidence_citations)
    state.evidence_citations = deduped
    if MEDIA_UNCERTAINTY_LIMITATION not in state.limitations:
        state.limitations.append(MEDIA_UNCERTAINTY_LIMITATION)

    risk_summary = score_risk_from_findings(
        state.findings,
        deduped,
        force_unknown_if_single_model=True,
    )
    explanation = AgentFinding(
        agent_code="AG-12",
        status="complete",
        duration_ms=2,
        risk_signal=None,
        confidence=risk_summary.confidence_percent,
        unknowns=["Single-model media output is never conclusive proof of authenticity."],
        limitations=[MEDIA_UNCERTAINTY_LIMITATION, NO_GUARANTEE_LIMITATION],
        summary=f"Media report assembled with preserved uncertainty (risk_level='{risk_summary.risk_level}').",
    )

    if on_stage:
        on_stage("complete", 100, "Media subgraph completed with explicit uncertainty notice.")

    report = build_final_report(
        state=state,
        title="Media Authenticity Report",
        risk_summary=risk_summary,
        explanation_finding=explanation,
        recommendations=["Verify high-stakes images/audio/video directly with the purported source."],
    )
    return report, state


def build_media_langgraph() -> Any:
    """Compile the Media scan subgraph using LangGraph when installed."""
    from langgraph.graph import END, START, StateGraph  # type: ignore[import-not-found]

    graph = StateGraph(dict)

    async def node_run(payload: dict[str, Any]) -> dict[str, Any]:
        report, updated = await run_media_scan_workflow(
            payload["state"],
            agents=payload.get("agents"),
            on_stage=payload.get("on_stage"),
        )
        return {"report": report, "state": updated}

    graph.add_node("media_subgraph", node_run)
    graph.add_edge(START, "media_subgraph")
    graph.add_edge("media_subgraph", END)
    return graph.compile()
