"""Incident Response subgraph: detection + Agent 7 + Agent 8 -> 9 -> 10 -> 11 (manual playbooks)."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from app.agents.orchestrator.schemas import (
    MANUAL_ACTION_NOTICE,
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

INCIDENT_WORKFLOW_SPEC = WorkflowGraphSpec(
    name="incident_response",
    modality="email",
    parallel_slots=(
        "incident_detection",
        "agent_7_threat_intel",
        "agent_8_cross_channel_correlation",
    ),
    sequential_slots=(
        "deduplicate_evidence",
        "agent_9_risk_assessment",
        "agent_10_explanation",
        "agent_11_incident_response",
    ),
    edges=(
        ("START", "incident_detection"),
        ("START", "agent_7_threat_intel"),
        ("START", "agent_8_cross_channel_correlation"),
        ("incident_detection", "deduplicate_evidence"),
        ("agent_7_threat_intel", "deduplicate_evidence"),
        ("agent_8_cross_channel_correlation", "deduplicate_evidence"),
        ("deduplicate_evidence", "agent_9_risk_assessment"),
        ("agent_9_risk_assessment", "agent_10_explanation"),
        ("agent_10_explanation", "agent_11_incident_response"),
        ("agent_11_incident_response", "END"),
    ),
)

_PLAYBOOKS_BY_TYPE: dict[str, tuple[str, ...]] = {
    "exposed_password": (
        "Manually rotate the affected password or API token from an official device.",
        "Revoke active sessions and enable phishing-resistant MFA.",
        "Audit recent sign-in logs for unrecognized access.",
    ),
    "payment_scam": (
        "Contact your bank/payment provider immediately using the official number on your card.",
        "Preserve message headers, receipts, and transaction IDs as evidence.",
        "File a fraud report with local authorities if funds moved.",
    ),
    "suspicious_link": (
        "Close the browser tab without entering credentials or downloading files.",
        "If credentials were entered, manually change passwords and revoke sessions.",
    ),
    "account_takeover": (
        "Use the provider's official account recovery portal manually.",
        "Rotate linked recovery email passwords and revoke third-party OAuth apps.",
    ),
    "sensitive_document": (
        "Assess recipients and revoke sharing links manually in your document platform.",
        "Notify your security/privacy contact if regulated PII was exposed.",
    ),
    "impersonation": (
        "Verify the request directly via a trusted phone number or official directory.",
        "Alert affected contacts manually not to respond to spoofed messages.",
    ),
}

_DETECTION_AGENT_CODE_BY_TYPE: dict[str, str] = {
    "suspicious_link": "AG-02",
    "exposed_password": "AG-09",
    "account_takeover": "AG-09",
    "payment_scam": "AG-01",
    "impersonation": "AG-01",
    "sensitive_document": "AG-07",
}


async def _stub_incident_detection(state: OrchestratorState) -> AgentFinding:
    inc_type = str(state.metadata.get("incident_type", "suspicious_link")).lower()
    code = _DETECTION_AGENT_CODE_BY_TYPE.get(inc_type, "AG-09")
    return AgentFinding(
        agent_code=code,
        status="complete",
        duration_ms=4,
        risk_signal=80.0,
        confidence=82.0,
        evidence_citations=[
            EvidenceItem(
                id=f"ev-{state.task_id}-inc",
                label=f"Incident triage: {inc_type}",
                detail="Initial severity triage completed from user-supplied sanitized summary.",
                severity="high",
                source=code,
                reliability="B",
            )
        ],
        unknowns=["Full forensic scope requires manual account/log verification."],
        limitations=[MANUAL_ACTION_NOTICE, NO_GUARANTEE_LIMITATION],
        summary=f"Incident '{inc_type}' triaged for manual containment playbook.",
    )


async def _stub_threat_intel(state: OrchestratorState) -> AgentFinding:
    return AgentFinding(
        agent_code="AG-11",
        status="unknown",
        duration_ms=3,
        risk_signal=None,
        confidence=None,
        unknowns=[f"External IOC correlation pending for incident {state.task_id}."],
        limitations=["No match in threat intel never means safe.", NO_GUARANTEE_LIMITATION],
        summary="Threat-intel check returned no confirmed match (preserved as unknown).",
    )


async def _stub_cross_channel(state: OrchestratorState) -> AgentFinding:
    return AgentFinding(
        agent_code="AG-08",
        status="unknown",
        duration_ms=2,
        risk_signal=None,
        confidence=None,
        unknowns=["Cross-channel history unavailable for automated linkage."],
        limitations=[NO_GUARANTEE_LIMITATION],
        summary="Cross-channel correlation marked unknown.",
    )


def default_incident_agents() -> dict[str, SpecialistAgentProtocol]:
    return {
        "incident_detection": CallableAgentAdapter("AG-09", _stub_incident_detection),
        "agent_7_threat_intel": CallableAgentAdapter("AG-11", _stub_threat_intel),
        "agent_8_cross_channel_correlation": CallableAgentAdapter("AG-08", _stub_cross_channel),
    }


async def run_incident_response_workflow(
    state: OrchestratorState,
    *,
    agents: Mapping[str, SpecialistAgentProtocol] | None = None,
) -> tuple[FinalReportPayload, OrchestratorState]:
    """Execute detection + 7 + 8 -> 9 -> 10 -> 11 (manual playbook, zero auto-execution)."""
    registry = dict(default_incident_agents())
    if agents:
        registry.update(agents)

    findings = await run_parallel_slots(state, registry, INCIDENT_WORKFLOW_SPEC.parallel_slots)
    merge_findings_into_state(state, findings)
    deduped = deduplicate_evidence(state.evidence_citations)
    state.evidence_citations = deduped

    risk_summary = score_risk_from_findings(state.findings, deduped)
    inc_type = str(state.metadata.get("incident_type", "suspicious_link")).lower()
    playbook_steps = list(_PLAYBOOKS_BY_TYPE.get(inc_type, _PLAYBOOKS_BY_TYPE["suspicious_link"]))

    # Always flag human approval required; SACHET never auto-executes account/payment actions.
    state.human_approval_required = True
    state.metadata["auto_executed_actions"] = 0

    explanation = AgentFinding(
        agent_code="AG-12",
        status="complete",
        duration_ms=2,
        risk_signal=None,
        confidence=risk_summary.confidence_percent,
        unknowns=[],
        limitations=[MANUAL_ACTION_NOTICE, NO_GUARANTEE_LIMITATION],
        summary=f"Incident explanation and manual playbook prepared for '{inc_type}'.",
    )
    report = build_final_report(
        state=state,
        title=f"Incident Response Plan — {inc_type.replace('_', ' ').title()}",
        risk_summary=risk_summary,
        explanation_finding=explanation,
        recommendations=playbook_steps,
    )
    return report, state


def build_incident_langgraph() -> Any:
    """Compile the Incident Response subgraph using LangGraph when installed."""
    from langgraph.graph import END, START, StateGraph  # type: ignore[import-not-found]

    graph = StateGraph(dict)

    async def node_run(payload: dict[str, Any]) -> dict[str, Any]:
        report, updated = await run_incident_response_workflow(
            payload["state"],
            agents=payload.get("agents"),
        )
        return {"report": report, "state": updated}

    graph.add_node("incident_subgraph", node_run)
    graph.add_edge(START, "incident_subgraph")
    graph.add_edge("incident_subgraph", END)
    return graph.compile()
