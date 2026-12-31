"""LangGraph-compatible node for Agent 2 (Communication Threat Detection / AG-01, AG-03)."""

from __future__ import annotations

import re
import time
from typing import Any

from app.agents.communication_threat.nlp_classifier import TransformerCommsClassifier
from app.agents.communication_threat.schemas import (
    AUTH_EVIDENCE_ONLY_NOTE,
    NO_E2EE_ACCESS_NOTE,
    CommunicationInput,
)
from app.agents.communication_threat.service import CommunicationThreatService
from app.agents.orchestrator.schemas import AgentFinding, OrchestratorState
from app.agents.orchestrator.tools import ExecutionGuard
from app.services.redaction_guard import redaction_guard

_HEADER_LINE_RE = re.compile(r"^(from|reply-to|subject|authentication-results|received-spf)\s*:\s*(.+)$", re.I)


def _build_comms_input(state: OrchestratorState) -> CommunicationInput:
    channel = "sms" if state.modality == "sms" else ("chat" if state.metadata.get("channel") == "chat" else "email")
    sender = str(state.metadata.get("sender", ""))
    reply_to = str(state.metadata.get("reply_to", "")) or None
    subject = str(state.metadata.get("subject", ""))
    headers: dict[str, str] = {}
    raw_auth = str(state.metadata.get("authentication_results", ""))
    if raw_auth:
        headers["Authentication-Results"] = raw_auth

    body_lines: list[str] = []
    for line in state.sanitized_payload.splitlines():
        m = _HEADER_LINE_RE.match(line.strip())
        if m and channel == "email":
            key, val = m.group(1).lower(), m.group(2).strip()
            if key == "from" and not sender:
                sender = val
            elif key == "reply-to" and not reply_to:
                reply_to = val
            elif key == "subject" and not subject:
                subject = val
            elif key in {"authentication-results", "received-spf"}:
                headers[key] = val
        else:
            body_lines.append(line)

    attachments_raw = str(state.metadata.get("attachments", "")).strip()
    attachments = [a.strip() for a in attachments_raw.split(",") if a.strip()] if attachments_raw else []

    return CommunicationInput(
        channel=channel,  # type: ignore[arg-type]
        task_id=state.task_id,
        sender=sender,
        reply_to=reply_to,
        subject=subject,
        body="\n".join(body_lines).strip() or state.sanitized_payload.strip(),
        headers=headers,
        attachments_meta=attachments,
    )


async def run_communication_threat_agent(
    state: OrchestratorState,
    *,
    service: CommunicationThreatService | None = None,
    classifier: TransformerCommsClassifier | None = None,
) -> AgentFinding:
    """Convert OrchestratorState -> AgentFinding preserving DMARC-evidence-only & unknown states."""
    guard = ExecutionGuard()
    active_service = service or CommunicationThreatService()
    active_classifier = classifier or TransformerCommsClassifier()
    default_code = "AG-03" if state.modality == "sms" else "AG-01"
    start = time.monotonic()

    try:
        inp = _build_comms_input(state)
        output = active_service.analyze(inp)
    except Exception as exc:  # noqa: BLE001
        return guard.make_failed_finding(
            default_code,
            exc,
            duration_ms=int((time.monotonic() - start) * 1000),
        )

    elapsed_ms = int((time.monotonic() - start) * 1000)
    if output.status in {"unknown", "failed"}:
        return AgentFinding(
            agent_code=output.agent_code,
            status=output.status,
            duration_ms=elapsed_ms,
            risk_signal=None,
            confidence=None,
            evidence_citations=output.evidence_citations,
            unknowns=output.unknowns or ["Insufficient communication data to evaluate."],
            limitations=output.limitations or [AUTH_EVIDENCE_ONLY_NOTE, NO_E2EE_ACCESS_NOTE],
            summary=output.summary,
        )

    sanitized_body = redaction_guard.redact(f"{inp.subject}\n{inp.body}").sanitized_text
    nlp_res = active_classifier.score(sanitized_body)
    combined_signal = round(max(output.risk_signal or 0.0, nlp_res.score), 1)

    limitations = list(output.limitations)
    if AUTH_EVIDENCE_ONLY_NOTE not in limitations:
        limitations.append(AUTH_EVIDENCE_ONLY_NOTE)
    limitations.append(
        f"NLP backend: {nlp_res.model_backend}, entities: {nlp_res.entities.backend} (uncalibrated)."
    )

    return AgentFinding(
        agent_code=output.agent_code,
        status="complete",
        duration_ms=elapsed_ms,
        risk_signal=combined_signal,
        confidence=output.confidence,
        evidence_citations=output.evidence_citations,
        unknowns=output.unknowns,
        limitations=limitations,
        summary=(
            f"{output.summary} "
            f"[nlp={nlp_res.model_backend}, score={combined_signal}]"
        ),
    )


class CommunicationThreatAgent:
    """SpecialistAgentProtocol wrapper plugging Agent 2 cleanly into comms_scan subgraph."""

    def __init__(
        self,
        *,
        agent_code: str = "AG-01",
        service: CommunicationThreatService | None = None,
        classifier: TransformerCommsClassifier | None = None,
    ) -> None:
        self.agent_code = agent_code
        self._service = service or CommunicationThreatService()
        self._classifier = classifier or TransformerCommsClassifier()

    async def execute(self, state: OrchestratorState) -> AgentFinding:
        return await run_communication_threat_agent(
            state,
            service=self._service,
            classifier=self._classifier,
        )


def as_langgraph_node(**kwargs: Any):  # type: ignore[no-untyped-def]
    """Return a LangGraph node callable expecting {'state': OrchestratorState}."""

    async def _node(payload: dict[str, Any]) -> dict[str, Any]:
        finding = await run_communication_threat_agent(payload["state"], **kwargs)
        return {"finding": finding}

    return _node
