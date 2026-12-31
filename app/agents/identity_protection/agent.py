"""LangGraph-compatible node for Agent 3 (Digital Identity Protection / AG-09)."""

from __future__ import annotations

import re
import time
from typing import Any

from app.agents.identity_protection.schemas import (
    ANONYMITY_REFUSAL_NOTE,
    IDENTITY_LIMITATION_NOTE,
    IdentityCheckInput,
)
from app.agents.identity_protection.service import IdentityProtectionService
from app.agents.orchestrator.schemas import AgentFinding, OrchestratorState
from app.agents.orchestrator.tools import ExecutionGuard

_FROM_RE = re.compile(r"(?im)^from\s*:\s*(.+)$")
_REPLY_TO_RE = re.compile(r"(?im)^reply-to\s*:\s*(.+)$")
_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@([A-Za-z0-9.-]+\.[A-Za-z]{2,})")


def _build_identity_input(state: OrchestratorState) -> IdentityCheckInput:
    claimed_org = str(state.metadata.get("claimed_org", "")).strip()
    display_name = str(state.metadata.get("display_name", "")).strip()
    sender_email = str(state.metadata.get("sender_email", state.metadata.get("sender", ""))).strip()
    domain = str(state.metadata.get("domain", "")).strip()
    reply_to_domain = str(state.metadata.get("reply_to_domain", "")).strip() or None
    deanon = bool(state.metadata.get("deanonymization_requested", False))

    text = state.sanitized_payload
    if not sender_email and not domain:
        from_match = _FROM_RE.search(text)
        if from_match:
            line = from_match.group(1).strip()
            if "<" in line and not display_name:
                display_name = line.split("<", 1)[0].strip().strip('"')
            em = _EMAIL_RE.search(line)
            if em:
                sender_email = em.group(0)
                domain = em.group(1).lower()

    if not reply_to_domain:
        rt_match = _REPLY_TO_RE.search(text)
        if rt_match:
            em = _EMAIL_RE.search(rt_match.group(1))
            if em:
                reply_to_domain = em.group(1).lower()

    return IdentityCheckInput(
        task_id=state.task_id,
        claimed_org=claimed_org,
        sender_email=sender_email,
        display_name=display_name or (claimed_org if not sender_email else ""),
        domain=domain,
        reply_to_domain=reply_to_domain,
        include_dns_rdap=bool(state.metadata.get("include_dns_rdap", False)),
        deanonymization_requested=deanon,
    )


async def run_identity_protection_agent(
    state: OrchestratorState,
    *,
    service: IdentityProtectionService | None = None,
) -> AgentFinding:
    """Convert OrchestratorState -> AgentFinding enforcing anonymity & unknown preservation."""
    guard = ExecutionGuard()
    active_service = service or IdentityProtectionService()
    start = time.monotonic()

    try:
        inp = _build_identity_input(state)
        output = active_service.analyze(inp)
    except Exception as exc:  # noqa: BLE001
        return guard.make_failed_finding(
            "AG-09",
            exc,
            duration_ms=int((time.monotonic() - start) * 1000),
        )

    elapsed_ms = int((time.monotonic() - start) * 1000)

    if output.anonymity_refused:
        return AgentFinding(
            agent_code="AG-09",
            status="skipped",
            duration_ms=elapsed_ms,
            risk_signal=None,
            confidence=None,
            evidence_citations=[],
            unknowns=[ANONYMITY_REFUSAL_NOTE],
            limitations=[ANONYMITY_REFUSAL_NOTE, IDENTITY_LIMITATION_NOTE],
            summary=output.summary,
        )

    if output.status in {"unknown", "failed"}:
        return AgentFinding(
            agent_code="AG-09",
            status=output.status,
            duration_ms=elapsed_ms,
            risk_signal=None,
            confidence=None,
            evidence_citations=output.evidence_citations,
            unknowns=output.unknowns or ["Identity/org metadata unavailable."],
            limitations=output.limitations or [IDENTITY_LIMITATION_NOTE],
            summary=output.summary,
        )

    return AgentFinding(
        agent_code="AG-09",
        status="complete",
        duration_ms=elapsed_ms,
        risk_signal=output.risk_signal,
        confidence=output.confidence,
        evidence_citations=output.evidence_citations,
        unknowns=output.unknowns,
        limitations=output.limitations,
        summary=output.summary,
    )


class IdentityProtectionAgent:
    """SpecialistAgentProtocol wrapper plugging Agent 3 cleanly into comms_scan subgraph."""

    agent_code = "AG-09"

    def __init__(self, *, service: IdentityProtectionService | None = None) -> None:
        self._service = service or IdentityProtectionService()

    async def execute(self, state: OrchestratorState) -> AgentFinding:
        return await run_identity_protection_agent(state, service=self._service)


def as_langgraph_node(**kwargs: Any):  # type: ignore[no-untyped-def]
    """Return a LangGraph node callable expecting {'state': OrchestratorState}."""

    async def _node(payload: dict[str, Any]) -> dict[str, Any]:
        finding = await run_identity_protection_agent(payload["state"], **kwargs)
        return {"finding": finding}

    return _node
