"""LangGraph-compatible node for Agent 1 (URL & Website Intelligence / AG-02)."""

from __future__ import annotations

import time
from typing import Any

from app.agents.orchestrator.schemas import AgentFinding, OrchestratorState
from app.agents.orchestrator.tools import ExecutionGuard
from app.agents.url_intelligence.ml_features import UrlRiskModelScorer
from app.agents.url_intelligence.schemas import HTTPS_SAFETY_NOTE, UrlScanInput
from app.agents.url_intelligence.service import UrlIntelligenceService


async def run_url_intelligence_agent(
    state: OrchestratorState,
    *,
    service: UrlIntelligenceService | None = None,
    scorer: UrlRiskModelScorer | None = None,
    include_dns: bool = True,
    include_rdap: bool = True,
    fetch_page_preview: bool = True,
) -> AgentFinding:
    """Convert OrchestratorState -> AgentFinding with strict SSRF and unknown propagation."""
    guard = ExecutionGuard()
    active_service = service or UrlIntelligenceService()
    active_scorer = scorer or UrlRiskModelScorer()
    start = time.monotonic()

    try:
        output = await active_service.analyze(
            UrlScanInput(
                url=state.sanitized_payload,
                task_id=state.task_id,
                include_dns=include_dns,
                include_rdap=include_rdap,
                fetch_page_preview=fetch_page_preview,
            )
        )
    except Exception as exc:  # noqa: BLE001
        elapsed_ms = int((time.monotonic() - start) * 1000)
        return guard.make_failed_finding("AG-02", exc, duration_ms=elapsed_ms)

    elapsed_ms = int((time.monotonic() - start) * 1000)
    if output.status in {"unknown", "failed"}:
        return AgentFinding(
            agent_code="AG-02",
            status=output.status,
            duration_ms=elapsed_ms,
            risk_signal=None,
            confidence=None,
            evidence_citations=output.evidence_citations,
            unknowns=output.unknowns or ["Target could not be verified safely."],
            limitations=output.limitations or [HTTPS_SAFETY_NOTE],
            summary=output.summary,
        )

    scored = active_scorer.score(output)
    combined_signal = max(output.risk_signal or 0.0, scored.score)
    limitations = list(output.limitations)
    if HTTPS_SAFETY_NOTE not in limitations:
        limitations.append(HTTPS_SAFETY_NOTE)
    limitations.append(f"Scoring backend: {scored.model_backend} (uncalibrated).")

    return AgentFinding(
        agent_code="AG-02",
        status="complete",
        duration_ms=elapsed_ms,
        risk_signal=round(combined_signal, 1),
        confidence=output.confidence,
        evidence_citations=output.evidence_citations,
        unknowns=output.unknowns,
        limitations=limitations,
        summary=(
            f"{output.summary} "
            f"[backend={scored.model_backend}, score={round(combined_signal, 1)}]"
        ),
    )


class UrlIntelligenceAgent:
    """SpecialistAgentProtocol wrapper plugging AG-02 cleanly into workflow subgraphs."""

    agent_code = "AG-02"

    def __init__(
        self,
        *,
        service: UrlIntelligenceService | None = None,
        scorer: UrlRiskModelScorer | None = None,
        include_dns: bool = True,
        include_rdap: bool = True,
        fetch_page_preview: bool = True,
    ) -> None:
        self._service = service or UrlIntelligenceService()
        self._scorer = scorer or UrlRiskModelScorer()
        self._include_dns = include_dns
        self._include_rdap = include_rdap
        self._fetch_page_preview = fetch_page_preview

    async def execute(self, state: OrchestratorState) -> AgentFinding:
        return await run_url_intelligence_agent(
            state,
            service=self._service,
            scorer=self._scorer,
            include_dns=self._include_dns,
            include_rdap=self._include_rdap,
            fetch_page_preview=self._fetch_page_preview,
        )


def as_langgraph_node(**kwargs: Any):  # type: ignore[no-untyped-def]
    """Return a LangGraph node callable expecting {'state': OrchestratorState}."""

    async def _node(payload: dict[str, Any]) -> dict[str, Any]:
        finding = await run_url_intelligence_agent(payload["state"], **kwargs)
        return {"finding": finding}

    return _node
