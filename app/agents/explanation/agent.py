"""LangGraph-compatible node for Agent 10: LLM -> citation validator -> safe deterministic fallback."""

from __future__ import annotations

import json
import time
from collections.abc import Sequence
from typing import Any

from app.agents.explanation.prompts import (
    EXPLANATION_SYSTEM_PROMPT,
    EXPLANATION_USER_TEMPLATE,
)
from app.agents.explanation.schemas import (
    EXPLANATION_LIMITATION_NOTE,
    EvidenceCitation,
    ExplanationInput,
    ExplanationOutput,
)
from app.agents.explanation.service import ExplanationService
from app.agents.explanation.tools import validate_and_filter_citations
from app.agents.orchestrator.schemas import AgentFinding, OrchestratorState, RiskSummary
from app.core.logging import scrub_text
from app.integrations.llm_gateway import LLMGateway, LLMRequest


async def run_explanation_agent(
    state: OrchestratorState,
    *,
    findings: Sequence[AgentFinding] | None = None,
    risk_summary: RiskSummary | None = None,
    service: ExplanationService | None = None,
    llm_gateway: LLMGateway | None = None,
    threat_indicator_ids: Sequence[str] = (),
) -> tuple[AgentFinding, ExplanationOutput]:
    """Run deterministic baseline -> optional LLM gateway -> strict citation validator -> fallback."""
    start = time.monotonic()
    active_service = service or ExplanationService()
    active_findings = list(findings) if findings is not None else list(state.findings)

    inp = ExplanationInput(
        task_id=state.task_id,
        modality=state.modality,
        agent_findings=active_findings,
        risk_assessment=risk_summary,
        claimed_brand_or_topic=str(state.metadata.get("claimed_org", "")),
        threat_indicator_ids=list(threat_indicator_ids),
    )

    baseline = active_service.build_report(inp)
    final_output = baseline

    if llm_gateway is not None and active_findings:
        valid_ids = sorted(
            {ev.id for f in active_findings for ev in f.evidence_citations}
            | {str(i) for i in threat_indicator_ids if i}
        )
        findings_compact = [
            {
                "agent_code": f.agent_code,
                "status": f.status,
                "summary": scrub_text(f.summary),
                "evidence_ids": [ev.id for ev in f.evidence_citations],
                "unknowns": [scrub_text(u) for u in f.unknowns],
            }
            for f in active_findings
        ]
        try:
            llm_resp = llm_gateway.invoke(
                LLMRequest(
                    system_prompt=EXPLANATION_SYSTEM_PROMPT,
                    user_prompt=EXPLANATION_USER_TEMPLATE.format(
                        modality=state.modality,
                        risk_json=json.dumps(risk_summary.model_dump() if risk_summary else {}),
                        valid_ids_json=json.dumps(valid_ids),
                        findings_json=json.dumps(findings_compact),
                        unknowns_json=json.dumps(baseline.unknowns),
                    ),
                    expect_json=True,
                    max_tokens=500,
                    timeout_seconds=6.0,
                )
            )
            parsed = llm_resp.parsed_json or {}
            raw_cits = [
                EvidenceCitation(
                    source_agent=str(c.get("source_agent", "unknown")),
                    finding_id=str(c.get("finding_id", "")),
                    excerpt=str(c.get("excerpt", "")),
                    verified=False,
                )
                for c in (parsed.get("citations") or [])
                if isinstance(c, dict)
            ]
            verified, dropped = validate_and_filter_citations(
                raw_cits,
                active_findings,
                known_indicator_ids=threat_indicator_ids,
            )

            # Reject hallucinated citations: fall back cleanly to deterministic verified report.
            if dropped:
                final_output = baseline.model_copy(
                    update={
                        "dropped_unverified_citations": dropped,
                        "generation_backend": "deterministic_fallback_after_citation_rejection",
                    }
                )
            elif parsed.get("summary") and parsed.get("why_it_matters"):
                final_output = baseline.model_copy(
                    update={
                        "summary": scrub_text(str(parsed["summary"])),
                        "why_it_matters": scrub_text(str(parsed["why_it_matters"])),
                        "potential_consequences": [
                            scrub_text(str(x))
                            for x in (parsed.get("potential_consequences") or baseline.potential_consequences)
                        ],
                        "recommended_actions": [
                            scrub_text(str(x))
                            for x in (parsed.get("recommended_actions") or baseline.recommended_actions)
                        ],
                        "citations": verified if verified else baseline.citations,
                        "dropped_unverified_citations": [],
                        "generation_backend": f"llm_verified:{llm_resp.provider}",
                    }
                )
        except Exception:  # noqa: BLE001
            final_output = baseline.model_copy(
                update={"generation_backend": "deterministic_fallback_after_llm_error"}
            )

    elapsed_ms = int((time.monotonic() - start) * 1000)

    # Update orchestrator state metadata with grounded explanation payload.
    state.metadata["explanation_backend"] = final_output.generation_backend
    for u in final_output.unknowns:
        if u not in state.unknowns:
            state.unknowns.append(u)
    for lim in final_output.limitations:
        if lim not in state.limitations:
            state.limitations.append(lim)

    limitations = list(final_output.limitations)
    if EXPLANATION_LIMITATION_NOTE not in limitations:
        limitations.append(EXPLANATION_LIMITATION_NOTE)

    finding = AgentFinding(
        agent_code="AG-12",
        status=final_output.status,
        duration_ms=elapsed_ms,
        risk_signal=None,
        confidence=risk_summary.confidence_percent if (risk_summary and final_output.status == "complete") else None,
        evidence_citations=list(state.evidence_citations),
        unknowns=final_output.unknowns,
        limitations=limitations,
        summary=f"{final_output.summary} [backend={final_output.generation_backend}]",
    )
    return finding, final_output


class ExplanationAgent:
    """SpecialistAgentProtocol wrapper plugging Agent 10 cleanly into workflow subgraphs."""

    agent_code = "AG-12"

    def __init__(
        self,
        *,
        service: ExplanationService | None = None,
        llm_gateway: LLMGateway | None = None,
    ) -> None:
        self._service = service or ExplanationService()
        self._llm_gateway = llm_gateway

    async def execute(self, state: OrchestratorState) -> AgentFinding:
        finding, _output = await run_explanation_agent(
            state,
            service=self._service,
            llm_gateway=self._llm_gateway,
        )
        return finding


def as_langgraph_node(**kwargs: Any):  # type: ignore[no-untyped-def]
    """Return a LangGraph node callable expecting {'state': OrchestratorState}."""

    async def _node(payload: dict[str, Any]) -> dict[str, Any]:
        finding, output = await run_explanation_agent(payload["state"], **kwargs)
        return {"finding": finding, "explanation": output}

    return _node
