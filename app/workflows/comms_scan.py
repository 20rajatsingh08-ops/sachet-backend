"""Email/Message Scan LangGraph subgraph: Agent 2 + 3 + 7 + 8 -> Agent 9 -> Agent 10."""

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
    WorkflowGraphSpec,
    build_final_report,
    deduplicate_evidence,
    merge_findings_into_state,
    run_parallel_slots,
    score_risk_from_findings,
)

COMMS_WORKFLOW_SPEC = WorkflowGraphSpec(
    name="comms_scan",
    modality="email",
    parallel_slots=(
        "agent_2_comms_threat",
        "agent_3_identity_protection",
        "agent_7_threat_intel",
        "agent_8_cross_channel_correlation",
    ),
    sequential_slots=("deduplicate_evidence", "agent_9_risk_assessment", "agent_10_explanation"),
    edges=(
        ("START", "agent_2_comms_threat"),
        ("START", "agent_3_identity_protection"),
        ("START", "agent_7_threat_intel"),
        ("START", "agent_8_cross_channel_correlation"),
        ("agent_2_comms_threat", "deduplicate_evidence"),
        ("agent_3_identity_protection", "deduplicate_evidence"),
        ("agent_7_threat_intel", "deduplicate_evidence"),
        ("agent_8_cross_channel_correlation", "deduplicate_evidence"),
        ("deduplicate_evidence", "agent_9_risk_assessment"),
        ("agent_9_risk_assessment", "agent_10_explanation"),
        ("agent_10_explanation", "END"),
    ),
)


async def _stub_comms_threat(state: OrchestratorState) -> AgentFinding:
    code = "AG-03" if state.modality == "sms" else "AG-01"
    lower = state.sanitized_payload.lower()
    urgent = any(tok in lower for tok in ("urgent", "otp", "wire", "gift card", "verify now"))
    return AgentFinding(
        agent_code=code,
        status="complete",
        duration_ms=4,
        risk_signal=74.0 if urgent else 16.0,
        confidence=80.0,
        evidence_citations=[
            EvidenceItem(
                id=f"ev-{state.task_id}-comms",
                label="Urgency/coercion cues" if urgent else "Baseline comms check",
                detail="SPF/DKIM/DMARC are evidence only; E2EE chats are never intercepted.",
                severity="high" if urgent else "low",
                source=code,
                reliability="B",
            )
        ],
        unknowns=["Full cryptographic header verification unavailable in preview."],
        limitations=["SPF/DKIM/DMARC pass never guarantees trustworthiness.", NO_GUARANTEE_LIMITATION],
        summary="Urgency/payment coercion markers flagged." if urgent else "No obvious coercion cues.",
    )


async def _stub_identity_protection(state: OrchestratorState) -> AgentFinding:
    has_redacted_cred = "[CREDENTIAL_REDACTED]" in state.sanitized_payload or "[API_KEY_REDACTED]" in state.sanitized_payload
    return AgentFinding(
        agent_code="AG-09",
        status="complete",
        duration_ms=3,
        risk_signal=78.0 if has_redacted_cred else 10.0,
        confidence=82.0 if has_redacted_cred else 70.0,
        evidence_citations=(
            [
                EvidenceItem(
                    id=f"ev-{state.task_id}-id",
                    label="Credential exposure cue",
                    detail="Masked credential token detected in communication body.",
                    severity="high",
                    source="AG-09",
                    reliability="A",
                )
            ]
            if has_redacted_cred
            else []
        ),
        unknowns=[],
        limitations=["SACHET never resets passwords or accounts automatically."],
        summary="Credential exposure detected; manual rotation advised." if has_redacted_cred else "No credential leak marker.",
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
        summary="Threat-intel correlation unavailable; preserved as unknown.",
    )


async def _stub_cross_channel_correlation(state: OrchestratorState) -> AgentFinding:
    return AgentFinding(
        agent_code="AG-08",
        status="unknown",
        duration_ms=2,
        risk_signal=None,
        confidence=None,
        evidence_citations=[],
        unknowns=["Insufficient cross-channel history to correlate repeat campaigns."],
        limitations=[NO_GUARANTEE_LIMITATION],
        summary="Cross-channel correlation recorded as unknown.",
    )


def default_comms_agents() -> dict[str, SpecialistAgentProtocol]:
    return {
        "agent_2_comms_threat": CallableAgentAdapter("AG-01", _stub_comms_threat),
        "agent_3_identity_protection": CallableAgentAdapter("AG-09", _stub_identity_protection),
        "agent_7_threat_intel": CallableAgentAdapter("AG-11", _stub_threat_intel),
        "agent_8_cross_channel_correlation": CallableAgentAdapter("AG-08", _stub_cross_channel_correlation),
    }


async def run_comms_scan_workflow(
    state: OrchestratorState,
    *,
    agents: Mapping[str, SpecialistAgentProtocol] | None = None,
) -> tuple[FinalReportPayload, OrchestratorState]:
    """Execute Agent 2 + 3 + 7 + 8 -> dedupe -> Agent 9 -> Agent 10."""
    registry = dict(default_comms_agents())
    if agents:
        registry.update(agents)

    findings = await run_parallel_slots(state, registry, COMMS_WORKFLOW_SPEC.parallel_slots)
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
        limitations=["SPF/DKIM/DMARC are evidence only.", NO_GUARANTEE_LIMITATION],
        summary=f"Communication scan completed with risk_level='{risk_summary.risk_level}'.",
    )
    report = build_final_report(
        state=state,
        title="Email / Message Security Report",
        risk_summary=risk_summary,
        explanation_finding=explanation,
        recommendations=["Verify urgent payment or OTP requests through an independent trusted channel."],
    )
    return report, state


def build_comms_langgraph() -> Any:
    """Compile the Comms scan subgraph using LangGraph when installed."""
    from langgraph.graph import END, START, StateGraph  # type: ignore[import-not-found]

    graph = StateGraph(dict)

    async def node_run(payload: dict[str, Any]) -> dict[str, Any]:
        report, updated = await run_comms_scan_workflow(payload["state"], agents=payload.get("agents"))
        return {"report": report, "state": updated}

    graph.add_node("comms_subgraph", node_run)
    graph.add_edge(START, "comms_subgraph")
    graph.add_edge("comms_subgraph", END)
    return graph.compile()
