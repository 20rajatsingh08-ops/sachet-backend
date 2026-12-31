"""LangGraph-compatible node for Agent 8 (Cross-Channel Correlation / AG-08)."""

from __future__ import annotations

import re
import time
from datetime import datetime, timezone
from typing import Any

from app.agents.cross_channel_correlation.schemas import (
    POSSIBLE_RELATIONSHIP_NOTE,
    CorrelationCandidate,
)
from app.agents.cross_channel_correlation.service import CrossChannelCorrelationService
from app.agents.cross_channel_correlation.tools import (
    CorrelationRepositoryProtocol,
    normalize_phone,
)
from app.agents.orchestrator.schemas import AgentFinding, OrchestratorState
from app.agents.orchestrator.tools import ExecutionGuard

_DOMAIN_RE = re.compile(r"\b(?:[a-z0-9-]+\.)+[a-z]{2,}\b", re.IGNORECASE)
_HASH_RE = re.compile(r"\b[a-f0-9]{64}\b", re.IGNORECASE)
_PHONE_RE = re.compile(r"(?<!\w)(?:\+?\d{1,3}[\s.-]?)?\(?\d{3}\)?[\s.-]\d{3}[\s.-]\d{4}(?!\w)")


def extract_candidate_from_state(state: OrchestratorState) -> CorrelationCandidate:
    """Extract normalized indicator candidate from OrchestratorState & prior findings."""
    texts = [state.sanitized_payload]
    for finding in state.findings:
        texts.append(finding.summary)
        for ev in finding.evidence_citations:
            texts.append(ev.detail)
    combined = " ".join(texts)

    domains = [str(state.metadata["domain"]).lower()] if state.metadata.get("domain") else []
    for d in _DOMAIN_RE.findall(combined):
        low = d.lower()
        if low not in domains and not low.endswith((".invalid", ".local")):
            domains.append(low)

    senders: list[str] = []
    if state.metadata.get("sender"):
        senders.append(str(state.metadata["sender"]).lower())

    phones: list[str] = []
    if state.metadata.get("phone"):
        norm = normalize_phone(str(state.metadata["phone"]))
        if norm:
            phones.append(norm)
    for ph in _PHONE_RE.findall(combined):
        norm = normalize_phone(ph)
        if norm and norm not in phones:
            phones.append(norm)

    hashes: list[str] = []
    if state.metadata.get("file_hash"):
        hashes.append(str(state.metadata["file_hash"]).lower())
    for h in _HASH_RE.findall(combined):
        low = h.lower()
        if low not in hashes:
            hashes.append(low)

    return CorrelationCandidate(
        scan_id=state.task_id,
        user_id=state.user_id,
        channel=state.modality,
        observed_at=state.started_at or datetime.now(timezone.utc).isoformat(),
        domains=domains[:20],
        senders=senders[:10],
        phones=phones[:10],
        file_hashes=hashes[:10],
    )


async def run_cross_channel_correlation_agent(
    state: OrchestratorState,
    *,
    service: CrossChannelCorrelationService | None = None,
    repo: CorrelationRepositoryProtocol | None = None,
    extra_candidates: list[CorrelationCandidate] | None = None,
) -> AgentFinding:
    """Read prior findings + user-scoped history and emit a bounded possible_relationship AgentFinding."""
    guard = ExecutionGuard()
    active_service = service or CrossChannelCorrelationService()
    start = time.monotonic()

    try:
        current = extract_candidate_from_state(state)
        history = list(repo.load_candidates(state.user_id)) if repo is not None else []
        if extra_candidates:
            history.extend(c for c in extra_candidates if c.user_id == state.user_id)

        # Avoid duplicate scan_id entries for the current scan.
        merged: list[CorrelationCandidate] = [c for c in history if c.scan_id != current.scan_id]
        merged.append(current)

        output = active_service.analyze(
            user_id=state.user_id,
            task_id=state.task_id,
            candidates=merged,
            repo=repo,
        )
    except Exception as exc:  # noqa: BLE001
        return guard.make_failed_finding(
            "AG-08",
            exc,
            duration_ms=int((time.monotonic() - start) * 1000),
        )

    elapsed_ms = int((time.monotonic() - start) * 1000)
    if output.status in {"unknown", "failed"}:
        return AgentFinding(
            agent_code="AG-08",
            status=output.status,
            duration_ms=elapsed_ms,
            risk_signal=None,
            confidence=None,
            evidence_citations=output.evidence_citations,
            unknowns=output.unknowns or ["Insufficient history for cross-channel correlation."],
            limitations=output.limitations or [POSSIBLE_RELATIONSHIP_NOTE],
            summary=output.summary,
        )

    return AgentFinding(
        agent_code="AG-08",
        status="complete",
        duration_ms=elapsed_ms,
        risk_signal=output.risk_signal,
        confidence=output.confidence,
        evidence_citations=output.evidence_citations,
        unknowns=output.unknowns,
        limitations=output.limitations,
        summary=output.summary,
    )


class CrossChannelCorrelationAgent:
    """SpecialistAgentProtocol wrapper plugging Agent 8 cleanly into workflow subgraphs."""

    agent_code = "AG-08"

    def __init__(
        self,
        *,
        service: CrossChannelCorrelationService | None = None,
        repo: CorrelationRepositoryProtocol | None = None,
    ) -> None:
        self._service = service or CrossChannelCorrelationService()
        self._repo = repo

    async def execute(self, state: OrchestratorState) -> AgentFinding:
        return await run_cross_channel_correlation_agent(
            state,
            service=self._service,
            repo=self._repo,
        )


def as_langgraph_node(**kwargs: Any):  # type: ignore[no-untyped-def]
    """Return a LangGraph node callable expecting {'state': OrchestratorState}."""

    async def _node(payload: dict[str, Any]) -> dict[str, Any]:
        finding = await run_cross_channel_correlation_agent(payload["state"], **kwargs)
        return {"finding": finding}

    return _node
