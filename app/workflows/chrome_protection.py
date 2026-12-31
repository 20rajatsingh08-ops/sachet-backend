"""Chrome Protection subgraph: Agent 12 + Agent 1 + optional Agent 7 -> 9 -> 10 (low-latency)."""

from __future__ import annotations

import asyncio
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

CHROME_WORKFLOW_SPEC = WorkflowGraphSpec(
    name="chrome_protection",
    modality="url",
    parallel_slots=("agent_12_chrome_protection", "agent_1_url_intel", "agent_7_threat_intel"),
    sequential_slots=("deduplicate_evidence", "agent_9_risk_assessment", "agent_10_explanation"),
    edges=(
        ("START", "agent_12_chrome_protection"),
        ("START", "agent_1_url_intel"),
        ("START", "agent_7_threat_intel"),
        ("agent_12_chrome_protection", "deduplicate_evidence"),
        ("agent_1_url_intel", "deduplicate_evidence"),
        ("agent_7_threat_intel", "deduplicate_evidence"),
        ("deduplicate_evidence", "agent_9_risk_assessment"),
        ("agent_9_risk_assessment", "agent_10_explanation"),
        ("agent_10_explanation", "END"),
    ),
)

FORBIDDEN_EXTENSION_FIELDS = frozenset(
    {"password", "passwords", "form_values", "formdata", "keystrokes", "cookies", "raw_dom"}
)

MIN_PERMISSIONS_NOTICE = (
    "Chrome Extension uses minimum Manifest V3 permissions; zero passwords or form values collected."
)


def strip_forbidden_extension_fields(state: OrchestratorState) -> list[str]:
    """Enforce zero password/form-value harvesting even if an unexpected client sends extra keys."""
    stripped: list[str] = []
    for key in list(state.metadata.keys()):
        if key.strip().lower() in FORBIDDEN_EXTENSION_FIELDS:
            state.metadata.pop(key, None)
            stripped.append(key)
    return stripped


async def _stub_chrome_protection(state: OrchestratorState) -> AgentFinding:
    stripped = state.metadata.get("stripped_forbidden_fields", "")
    note = (
        f"Stripped disallowed payload fields: {stripped}."
        if stripped
        else "Minimum-permission payload verified (URL only)."
    )
    return AgentFinding(
        agent_code="AG-12",
        status="complete",
        duration_ms=1,
        risk_signal=None,
        confidence=90.0,
        evidence_citations=[],
        unknowns=[],
        limitations=[MIN_PERMISSIONS_NOTICE, NO_GUARANTEE_LIMITATION],
        summary=note,
    )


async def _stub_url_intel(state: OrchestratorState) -> AgentFinding:
    guard = ExecutionGuard()
    normalized, blocked = guard.check_url_or_unknown("AG-02", state.sanitized_payload, duration_ms=2)
    if blocked is not None:
        return blocked
    is_phish = any(tok in (normalized or "").lower() for tok in ("micros0ft", "verify-auth", "bit.ly"))
    return AgentFinding(
        agent_code="AG-02",
        status="complete",
        duration_ms=2,
        risk_signal=88.0 if is_phish else 10.0,
        confidence=85.0,
        evidence_citations=(
            [
                EvidenceItem(
                    id=f"ev-{state.task_id}-ext-url",
                    label="Lookalike navigation alert",
                    detail="Matched lookalike phishing pattern during low-latency navigation check.",
                    severity="critical",
                    source="AG-02",
                    reliability="B",
                )
            ]
            if is_phish
            else []
        ),
        unknowns=["Deep DOM inspection intentionally disabled to protect user privacy."],
        limitations=["HTTPS alone does not prove trustworthiness.", MIN_PERMISSIONS_NOTICE],
        summary="Lookalike warning triggered." if is_phish else "No local lookalike heuristic cue.",
    )


async def _stub_threat_intel(state: OrchestratorState) -> AgentFinding:
    return AgentFinding(
        agent_code="AG-11",
        status="unknown",
        duration_ms=1,
        risk_signal=None,
        confidence=None,
        unknowns=[f"Cached threat-intel lookup returned no hit for {state.task_id}."],
        limitations=["No match != safe.", NO_GUARANTEE_LIMITATION],
        summary="Fast-path intel lookup unavailable or returned no match.",
    )


def default_chrome_agents() -> dict[str, SpecialistAgentProtocol]:
    return {
        "agent_12_chrome_protection": CallableAgentAdapter("AG-12", _stub_chrome_protection),
        "agent_1_url_intel": CallableAgentAdapter("AG-02", _stub_url_intel),
        "agent_7_threat_intel": CallableAgentAdapter("AG-11", _stub_threat_intel),
    }


async def run_chrome_protection_workflow(
    state: OrchestratorState,
    *,
    agents: Mapping[str, SpecialistAgentProtocol] | None = None,
    fast_timeout_s: float = 4.0,
    skip_intel_on_cache_hit: bool = False,
) -> tuple[FinalReportPayload, OrchestratorState]:
    """Low-latency Chrome check: strip forbidden fields -> parallel (12+1+opt 7) -> 9 -> 10."""
    stripped = strip_forbidden_extension_fields(state)
    if stripped:
        state.metadata["stripped_forbidden_fields"] = ",".join(sorted(stripped))

    registry = dict(default_chrome_agents())
    if agents:
        registry.update(agents)

    slots = (
        ("agent_12_chrome_protection", "agent_1_url_intel")
        if skip_intel_on_cache_hit
        else CHROME_WORKFLOW_SPEC.parallel_slots
    )

    try:
        findings = await asyncio.wait_for(
            run_parallel_slots(state, registry, slots),
            timeout=max(0.05, fast_timeout_s),
        )
    except TimeoutError:
        findings = [
            AgentFinding(
                agent_code="AG-02",
                status="unknown",
                duration_ms=int(fast_timeout_s * 1000),
                risk_signal=None,
                confidence=None,
                unknowns=[f"Low-latency check timed out after {fast_timeout_s:.1f}s (graceful offline fallback)."],
                limitations=[MIN_PERMISSIONS_NOTICE, NO_GUARANTEE_LIMITATION],
                summary="Chrome URL check timed out; preserved as unknown.",
            )
        ]

    if skip_intel_on_cache_hit:
        findings.append(
            AgentFinding(
                agent_code="AG-11",
                status="skipped",
                duration_ms=0,
                risk_signal=None,
                confidence=None,
                unknowns=["Skipped live intel lookup (fast cache path)."],
                limitations=["No match != safe."],
                summary="Intel lookup skipped for low-latency cached navigation path.",
            )
        )

    merge_findings_into_state(state, findings)
    deduped = deduplicate_evidence(state.evidence_citations)
    state.evidence_citations = deduped
    if MIN_PERMISSIONS_NOTICE not in state.limitations:
        state.limitations.append(MIN_PERMISSIONS_NOTICE)

    risk_summary = score_risk_from_findings(state.findings, deduped)
    explanation = AgentFinding(
        agent_code="AG-12",
        status="complete",
        duration_ms=1,
        risk_signal=None,
        confidence=risk_summary.confidence_percent,
        unknowns=[],
        limitations=[MIN_PERMISSIONS_NOTICE, NO_GUARANTEE_LIMITATION],
        summary=f"Chrome protection verdict: risk_level='{risk_summary.risk_level}'.",
    )
    recs = (
        ["Pause before signing in and double-check the exact hostname."]
        if risk_summary.risk_level in {"high", "critical"}
        else ["Continue verifying sensitive login pages via bookmarks."]
    )
    report = build_final_report(
        state=state,
        title="Chrome Protection URL Check",
        risk_summary=risk_summary,
        explanation_finding=explanation,
        recommendations=recs,
    )
    return report, state


def build_chrome_langgraph() -> Any:
    """Compile the Chrome Protection subgraph using LangGraph when installed."""
    from langgraph.graph import END, START, StateGraph  # type: ignore[import-not-found]

    graph = StateGraph(dict)

    async def node_run(payload: dict[str, Any]) -> dict[str, Any]:
        report, updated = await run_chrome_protection_workflow(
            payload["state"],
            agents=payload.get("agents"),
            fast_timeout_s=float(payload.get("fast_timeout_s", 4.0)),
            skip_intel_on_cache_hit=bool(payload.get("skip_intel_on_cache_hit", False)),
        )
        return {"report": report, "state": updated}

    graph.add_node("chrome_subgraph", node_run)
    graph.add_edge(START, "chrome_subgraph")
    graph.add_edge("chrome_subgraph", END)
    return graph.compile()
