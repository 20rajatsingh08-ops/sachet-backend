"""LangGraph-compatible node for Agent 5 (Privacy Guardian / AG-10)."""

from __future__ import annotations

import json
import time
from typing import Any

from app.agents.orchestrator.schemas import AgentFinding, OrchestratorState
from app.agents.orchestrator.tools import ExecutionGuard
from app.agents.privacy_guardian.prompts import (
    SAFER_PROMPT_SYSTEM_PROMPT,
    SAFER_PROMPT_USER_TEMPLATE,
)
from app.agents.privacy_guardian.schemas import (
    PRIVACY_LIMITATION_NOTE,
    PrivacyScanInput,
)
from app.agents.privacy_guardian.service import PrivacyGuardianService
from app.integrations.llm_gateway import LLMGateway, LLMRequest
from app.services.redaction_guard import redaction_guard


async def run_privacy_guardian_agent(
    state: OrchestratorState,
    *,
    service: PrivacyGuardianService | None = None,
    llm_gateway: LLMGateway | None = None,
    ocr_file_bytes: bytes | None = None,
    ocr_content_type: str = "",
) -> AgentFinding:
    """Execute mandatory local redaction BEFORE any external LLM call and return AgentFinding."""
    guard = ExecutionGuard()
    active_service = service or PrivacyGuardianService()
    start = time.monotonic()

    local_only = bool(state.metadata.get("local_only", True))
    ocr_enabled = bool(state.metadata.get("ocr_enabled", ocr_file_bytes is not None))

    try:
        output = active_service.analyze(
            PrivacyScanInput(
                task_id=state.task_id,
                prompt=state.sanitized_payload,
                document_ref=str(state.metadata.get("document_ref", "")) or None,
                ocr_enabled=ocr_enabled,
                local_only=local_only,
                ocr_file_bytes=ocr_file_bytes,
                ocr_content_type=ocr_content_type,
            )
        )
    except Exception as exc:  # noqa: BLE001
        return guard.make_failed_finding(
            "AG-10",
            exc,
            duration_ms=int((time.monotonic() - start) * 1000),
        )

    elapsed_ms = int((time.monotonic() - start) * 1000)

    # Immediately overwrite state.sanitized_payload so NO downstream node can ever see raw secrets.
    state.sanitized_payload = output.redaction.redacted_text
    state.metadata["redacted_count"] = len(output.redaction.entities)
    state.metadata["redaction_categories"] = ",".join(sorted(output.redaction.entity_counts.keys()))
    state.metadata["safer_prompt"] = output.redaction.safer_prompt

    if output.status in {"unknown", "failed"}:
        return AgentFinding(
            agent_code="AG-10",
            status=output.status,
            duration_ms=elapsed_ms,
            risk_signal=None,
            confidence=None,
            evidence_citations=output.evidence_citations,
            unknowns=output.unknowns or ["No readable content available for privacy redaction."],
            limitations=output.limitations or [PRIVACY_LIMITATION_NOTE],
            summary=output.summary,
        )

    # Optional external LLM safer-prompt refinement: ONLY when local_only=False AND already redacted!
    if (not local_only) and llm_gateway is not None and output.redaction.entities:
        redaction_guard.assert_no_raw_secrets(output.redaction.redacted_text)
        try:
            llm_resp = llm_gateway.invoke(
                LLMRequest(
                    system_prompt=SAFER_PROMPT_SYSTEM_PROMPT,
                    user_prompt=SAFER_PROMPT_USER_TEMPLATE.format(
                        categories_json=json.dumps(sorted(output.redaction.entity_counts.keys())),
                        redacted_text=output.redaction.redacted_text,
                    ),
                    max_tokens=400,
                    timeout_seconds=6.0,
                )
            )
            state.metadata["safer_prompt"] = redaction_guard.redact(llm_resp.content).sanitized_text
        except Exception:  # noqa: BLE001
            # Keep deterministic local safer_prompt on LLM failure.
            pass

    return AgentFinding(
        agent_code="AG-10",
        status="complete",
        duration_ms=elapsed_ms,
        risk_signal=output.risk_signal,
        confidence=output.confidence,
        evidence_citations=output.evidence_citations,
        unknowns=output.unknowns,
        limitations=output.limitations,
        summary=output.summary,
    )


class PrivacyGuardianAgent:
    """SpecialistAgentProtocol wrapper plugging Agent 5 cleanly into privacy_scan subgraph."""

    agent_code = "AG-10"

    def __init__(
        self,
        *,
        service: PrivacyGuardianService | None = None,
        llm_gateway: LLMGateway | None = None,
    ) -> None:
        self._service = service or PrivacyGuardianService()
        self._llm_gateway = llm_gateway

    async def execute(self, state: OrchestratorState) -> AgentFinding:
        return await run_privacy_guardian_agent(
            state,
            service=self._service,
            llm_gateway=self._llm_gateway,
        )


def as_langgraph_node(**kwargs: Any):  # type: ignore[no-untyped-def]
    """Return a LangGraph node callable expecting {'state': OrchestratorState}."""

    async def _node(payload: dict[str, Any]) -> dict[str, Any]:
        finding = await run_privacy_guardian_agent(payload["state"], **kwargs)
        return {"finding": finding, "state": payload["state"]}

    return _node
