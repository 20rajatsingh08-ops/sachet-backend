"""Shared protocols, topology descriptors, and evidence deduplication for scan subgraphs."""

from __future__ import annotations

import asyncio
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any, Literal, Protocol, runtime_checkable

from app.agents.orchestrator.schemas import (
    NO_GUARANTEE_LIMITATION,
    AgentFinding,
    EvidenceItem,
    FinalReportPayload,
    InputModality,
    OrchestratorState,
    RiskLevel,
    RiskSummary,
)
from app.core.logging import scrub_text

StageHook = Callable[[str, int, str], None]

_RELIABILITY_RANK = {"A": 3, "B": 2, "C": 1}


@runtime_checkable
class SpecialistAgentProtocol(Protocol):
    """Pluggable interface allowing stubbed or real specialist agents to drop into any subgraph."""

    agent_code: str

    async def execute(self, state: OrchestratorState) -> AgentFinding: ...


@dataclass(frozen=True)
class CallableAgentAdapter:
    """Adapts an async callable into SpecialistAgentProtocol."""

    agent_code: str
    fn: Callable[[OrchestratorState], Any]

    async def execute(self, state: OrchestratorState) -> AgentFinding:
        return await self.fn(state)


@dataclass(frozen=True)
class WorkflowGraphSpec:
    """Introspectable LangGraph topology specification for a scan subgraph."""

    name: str
    modality: InputModality
    parallel_slots: tuple[str, ...]
    sequential_slots: tuple[str, ...]
    edges: tuple[tuple[str, str], ...]


def deduplicate_evidence(items: list[EvidenceItem]) -> list[EvidenceItem]:
    """Deduplicate evidence items before risk scoring, keeping highest reliability."""
    best_by_key: dict[tuple[str, str, str], EvidenceItem] = {}
    for item in items:
        key = (
            item.label.strip().lower(),
            item.source.strip().upper(),
            item.severity,
        )
        existing = best_by_key.get(key)
        if existing is None:
            best_by_key[key] = item
            continue
        if _RELIABILITY_RANK.get(item.reliability, 0) > _RELIABILITY_RANK.get(existing.reliability, 0):
            best_by_key[key] = item
    return list(best_by_key.values())


def score_risk_from_findings(
    findings: list[AgentFinding],
    deduped_evidence: list[EvidenceItem],
    *,
    force_unknown_if_single_model: bool = False,
) -> RiskSummary:
    """Agent 9 (Risk Assessment): compute separated RiskSummary from deduplicated evidence."""
    signals = [f.risk_signal for f in findings if f.status == "complete" and f.risk_signal is not None]
    confs = [f.confidence for f in findings if f.status == "complete" and f.confidence is not None]
    has_uncertainty = any(f.status in {"unknown", "failed"} for f in findings)

    if not signals and not deduped_evidence:
        return RiskSummary(
            risk_level="unknown",
            experimental_score=None,
            confidence_percent=None,
            confidence_band="unverified",
            trust_status="unknown",
        )

    sev_scores = {"critical": 90.0, "high": 72.0, "medium": 48.0, "low": 18.0, "unknown": 0.0}
    ev_peak = max((sev_scores.get(e.severity, 0.0) for e in deduped_evidence if e.severity != "unknown"), default=0.0)
    sig_peak = max(signals) if signals else 0.0
    combined = max(sig_peak, ev_peak)
    avg_conf = round(sum(confs) / len(confs), 1) if confs else None

    if force_unknown_if_single_model and combined < 60:
        return RiskSummary(
            risk_level="unknown",
            experimental_score=round(combined, 1) if signals else None,
            confidence_percent=avg_conf,
            confidence_band="low" if avg_conf is not None and avg_conf < 60 else "moderate",
            trust_status="unverified",
        )

    if combined >= 80:
        level: RiskLevel = "critical"
    elif combined >= 60:
        level = "high"
    elif combined >= 30:
        level = "medium"
    elif signals or deduped_evidence:
        level = "low"
    else:
        level = "unknown"

    conf_band: Literal["high", "moderate", "low", "unverified"] = "unverified"
    if avg_conf is not None:
        if avg_conf >= 80:
            conf_band = "high"
        elif avg_conf >= 55:
            conf_band = "moderate"
        else:
            conf_band = "low"

    return RiskSummary(
        risk_level=level,
        experimental_score=round(combined, 1),
        confidence_percent=avg_conf,
        confidence_band=conf_band,
        trust_status="evidence-only" if has_uncertainty or level in {"high", "critical"} else "verified",
    )


def merge_findings_into_state(
    state: OrchestratorState,
    findings: list[AgentFinding],
) -> tuple[list[EvidenceItem], RiskSummary]:
    """Merge parallel specialist findings, deduplicate evidence, and update state."""
    raw_evidence: list[EvidenceItem] = list(state.evidence_citations)
    for finding in findings:
        state.agent_statuses[finding.agent_code] = finding.status
        state.findings.append(finding)
        raw_evidence.extend(finding.evidence_citations)
        for u in finding.unknowns:
            if u not in state.unknowns:
                state.unknowns.append(u)
        for lim in finding.limitations:
            if lim not in state.limitations:
                state.limitations.append(lim)
        if finding.status == "failed":
            state.errors.append(f"{finding.agent_code}: {finding.summary}")

    deduped = deduplicate_evidence(raw_evidence)
    state.evidence_citations = deduped
    return deduped, score_risk_from_findings(state.findings, deduped)


async def run_parallel_slots(
    state: OrchestratorState,
    agents: Mapping[str, SpecialistAgentProtocol],
    slot_order: tuple[str, ...],
) -> list[AgentFinding]:
    """Run pluggable specialist slots concurrently and preserve explicit failure/unknown state."""

    async def _invoke(slot: str) -> AgentFinding:
        agent = agents[slot]
        try:
            return await agent.execute(state)
        except Exception as exc:  # noqa: BLE001
            safe_err = scrub_text(f"{type(exc).__name__}: {exc}")
            return AgentFinding(
                agent_code=agent.agent_code,
                status="failed",
                duration_ms=0,
                risk_signal=None,
                confidence=None,
                evidence_citations=[],
                unknowns=[f"Slot '{slot}' failed: {safe_err}"],
                limitations=[NO_GUARANTEE_LIMITATION],
                summary=f"Specialist '{slot}' failed safely ({safe_err}).",
            )

    return list(await asyncio.gather(*(_invoke(slot) for slot in slot_order)))


def build_final_report(
    *,
    state: OrchestratorState,
    title: str,
    risk_summary: RiskSummary,
    explanation_finding: AgentFinding,
    recommendations: list[str],
) -> FinalReportPayload:
    state.agent_statuses[explanation_finding.agent_code] = explanation_finding.status
    state.findings.append(explanation_finding)
    for lim in explanation_finding.limitations:
        if lim not in state.limitations:
            state.limitations.append(lim)
    return FinalReportPayload(
        id=f"rpt_{state.task_id}",
        task_id=state.task_id,
        title=title,
        modality=state.modality,
        target_preview=scrub_text(state.sanitized_payload[:120] or f"{state.modality} input"),
        risk_summary=risk_summary,
        confidence_percent=risk_summary.confidence_percent,
        evidence_citations=state.evidence_citations,
        unknowns=state.unknowns,
        limitations=state.limitations,
        recommendations=recommendations,
        agent_trace=state.findings,
    )
