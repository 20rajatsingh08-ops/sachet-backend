"""LangGraph-compatible node for Agent 9 (Risk Assessment) with risk_assessments persistence."""

from __future__ import annotations

import time
import uuid
from collections.abc import Sequence
from datetime import datetime, timezone
from typing import Any, Protocol

from app.agents.orchestrator.schemas import (
    NO_GUARANTEE_LIMITATION,
    AgentFinding,
    OrchestratorState,
    RiskSummary,
)
from app.agents.risk_assessment.schemas import (
    UNCALIBRATED_WARNING,
    ComponentScores,
    RiskAssessmentOutput,
)
from app.agents.risk_assessment.service import RiskAssessmentService
from app.core.logging import scrub_text


class RiskPersistenceRepositoryProtocol(Protocol):
    """Repository hook persisting risk_assessments rows scoped to user_id."""

    def save_risk_assessment(self, user_id: str, row: dict[str, Any]) -> None: ...


class InMemoryRiskRepository:
    """User-scoped in-memory mirror of the PostgreSQL risk_assessments table."""

    def __init__(self) -> None:
        self._rows: dict[str, tuple[str, dict[str, Any]]] = {}

    def save_risk_assessment(self, user_id: str, row: dict[str, Any]) -> None:
        scan_id = str(row["scan_id"])
        self._rows[scan_id] = (user_id, dict(row))

    def get_by_scan(self, scan_id: str, *, user_id: str) -> dict[str, Any] | None:
        entry = self._rows.get(scan_id)
        if entry is None:
            return None
        owner_id, row = entry
        if owner_id != user_id:
            raise PermissionError("Cross-user access to risk_assessments row denied.")
        return row


def _safe_uuid_str(raw: str) -> str:
    try:
        return str(uuid.UUID(raw))
    except ValueError:
        return str(uuid.uuid5(uuid.NAMESPACE_URL, f"cyberguard:{raw}"))


def build_risk_assessment_row(
    state: OrchestratorState,
    output: RiskAssessmentOutput,
) -> dict[str, Any]:
    """Build a RiskAssessmentModel-compatible row (zero raw secrets)."""
    has_uncertainty = bool(output.unknowns) or output.risk_level == "insufficient_data"
    trust_status = (
        "unknown"
        if output.risk_level == "insufficient_data"
        else ("evidence-only" if has_uncertainty or output.risk_level in {"high", "critical"} else "verified")
    )
    return {
        "id": _safe_uuid_str(f"{state.task_id}:risk_assessment"),
        "user_id": _safe_uuid_str(state.user_id),
        "scan_id": _safe_uuid_str(state.task_id),
        "task_id": state.task_id,
        "risk_level": "unknown" if output.risk_level == "insufficient_data" else output.risk_level,
        "experimental_score": output.risk_score,
        "score_formula_version": output.calibration.formula_version,
        "confidence_percent": output.confidence.score if output.risk_level != "insufficient_data" else None,
        "confidence_band": output.confidence.band,
        "trust_status": trust_status,
        "component_scores": output.components.as_dict(),
        "created_at": datetime.now(timezone.utc).isoformat(),
    }


def to_orchestrator_risk_summary(output: RiskAssessmentOutput) -> RiskSummary:
    """Convert RiskAssessmentOutput to Orchestrator's RiskSummary contract."""
    mapped_level = "unknown" if output.risk_level == "insufficient_data" else output.risk_level
    has_uncertainty = bool(output.unknowns) or mapped_level == "unknown"
    trust = (
        "unknown"
        if mapped_level == "unknown"
        else ("evidence-only" if has_uncertainty or mapped_level in {"high", "critical"} else "verified")
    )
    return RiskSummary(
        risk_level=mapped_level,  # type: ignore[arg-type]
        experimental_score=output.risk_score,
        confidence_percent=None if mapped_level == "unknown" else output.confidence.score,
        confidence_band=output.confidence.band,
        trust_status=trust,  # type: ignore[arg-type]
        score_formula_version=f"{output.calibration.formula_version} ({output.calibration.status})",
        component_scores={
            "T_threat_intel": output.components.T,
            "B_behavioral_language": output.components.B,
            "I_identity_infra": output.components.I,
            "C_content_media": output.components.C,
            "S_secret_privacy": output.components.S,
        },
    )


async def run_risk_assessment_agent(
    state: OrchestratorState,
    *,
    findings: Sequence[AgentFinding] | None = None,
    components: ComponentScores | None = None,
    service: RiskAssessmentService | None = None,
    risk_repo: RiskPersistenceRepositoryProtocol | None = None,
    stale_hit_count: int = 0,
) -> tuple[AgentFinding, RiskAssessmentOutput]:
    """Run Agent 9 over upstream findings, persist risk_assessments row, and emit AgentFinding."""
    start = time.monotonic()
    active_service = service or RiskAssessmentService()
    active_findings = list(findings) if findings is not None else list(state.findings)

    output = active_service.assess(
        active_findings,
        components=components,
        stale_hit_count=stale_hit_count,
    )
    elapsed_ms = int((time.monotonic() - start) * 1000)

    if risk_repo is not None:
        row = build_risk_assessment_row(state, output)
        risk_repo.save_risk_assessment(state.user_id, row)

    limitations = list(output.limitations)
    for required in (UNCALIBRATED_WARNING, NO_GUARANTEE_LIMITATION):
        if required not in limitations:
            limitations.append(required)

    if output.risk_level == "insufficient_data":
        finding = AgentFinding(
            agent_code="AG-09",
            status="unknown",
            duration_ms=elapsed_ms,
            risk_signal=None,
            confidence=None,
            evidence_citations=output.deduplicated_evidence,
            unknowns=output.unknowns or ["Insufficient verified evidence to score risk."],
            limitations=limitations,
            summary=scrub_text(output.summary),
        )
    else:
        finding = AgentFinding(
            agent_code="AG-09",
            status="complete",
            duration_ms=elapsed_ms,
            risk_signal=output.risk_score,
            confidence=output.confidence.score,
            evidence_citations=output.deduplicated_evidence,
            unknowns=output.unknowns,
            limitations=limitations,
            summary=scrub_text(output.summary),
        )

    return finding, output


class RiskAssessmentAgent:
    """Reusable wrapper exposing Agent 9 to LangGraph subgraphs."""

    agent_code = "AG-09"

    def __init__(
        self,
        *,
        service: RiskAssessmentService | None = None,
        risk_repo: RiskPersistenceRepositoryProtocol | None = None,
    ) -> None:
        self._service = service or RiskAssessmentService()
        self._risk_repo = risk_repo

    async def execute(self, state: OrchestratorState) -> AgentFinding:
        finding, _output = await run_risk_assessment_agent(
            state,
            service=self._service,
            risk_repo=self._risk_repo,
        )
        return finding


def as_langgraph_node(**kwargs: Any):  # type: ignore[no-untyped-def]
    """Return a LangGraph node callable expecting {'state': OrchestratorState}."""

    async def _node(payload: dict[str, Any]) -> dict[str, Any]:
        finding, output = await run_risk_assessment_agent(payload["state"], **kwargs)
        return {
            "finding": finding,
            "risk_output": output,
            "risk_summary": to_orchestrator_risk_summary(output),
        }

    return _node
