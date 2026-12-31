"""LangGraph-compatible node for Agent 12 (Chrome Protection) with strict latency budget."""

from __future__ import annotations

import asyncio
import time
from typing import Any

from app.agents.chrome_protection.schemas import (
    CHROME_PRIVACY_NOTICE,
    ExtensionUrlCheckRequest,
    ExtensionUrlCheckResponse,
)
from app.agents.chrome_protection.service import (
    ChromeProtectionService,
    ExtensionRateLimitError,
)
from app.agents.chrome_protection.tools import (
    PrivacyBoundaryError,
    sanitize_extension_payload,
)
from app.agents.orchestrator.schemas import AgentFinding, EvidenceItem, OrchestratorState


async def run_chrome_protection_agent(
    state: OrchestratorState,
    *,
    service: ChromeProtectionService | None = None,
    latency_budget_s: float = 2.5,
) -> tuple[AgentFinding, ExtensionUrlCheckResponse]:
    """Run bounded-latency browser navigation check and emit AgentFinding (AG-12)."""
    active_service = service or ChromeProtectionService()
    start = time.monotonic()

    # Strip any forbidden password/form/HTML keys before processing.
    _cleaned_meta, stripped_keys = sanitize_extension_payload(
        state.metadata,
        strict_reject=False,
    )
    if stripped_keys:
        state.metadata["stripped_forbidden_fields"] = ",".join(stripped_keys)

    req = ExtensionUrlCheckRequest(
        url=state.sanitized_payload.strip() or "about:blank",
        tab_context_hash=str(state.metadata.get("tab_context_hash", "")) or None,
        user_opt_in_history=bool(state.metadata.get("user_opt_in_history", False)),
    )

    try:
        res = await asyncio.wait_for(
            asyncio.to_thread(active_service.check_url, state.user_id, req),
            timeout=max(0.05, latency_budget_s),
        )
    except TimeoutError:
        elapsed_ms = int((time.monotonic() - start) * 1000)
        timeout_resp = ExtensionUrlCheckResponse(
            normalized_url=req.url,
            risk_level="unknown",
            confidence=None,
            warning_type="unknown",
            reason=f"Chrome check exceeded {latency_budget_s:.1f}s latency budget (graceful fallback).",
            unknowns=["Backend navigation check timed out; preserved as unknown."],
            cached=False,
        )
        return (
            AgentFinding(
                agent_code="AG-12",
                status="unknown",
                duration_ms=elapsed_ms,
                risk_signal=None,
                confidence=None,
                unknowns=timeout_resp.unknowns,
                limitations=[CHROME_PRIVACY_NOTICE],
                summary=timeout_resp.reason,
            ),
            timeout_resp,
        )
    except (PrivacyBoundaryError, ExtensionRateLimitError, Exception) as exc:  # noqa: BLE001
        elapsed_ms = int((time.monotonic() - start) * 1000)
        err_resp = ExtensionUrlCheckResponse(
            normalized_url="[UNAVAILABLE]",
            risk_level="unknown",
            confidence=None,
            warning_type="unknown",
            reason=f"Chrome check could not complete ({type(exc).__name__}).",
            unknowns=[f"Check halted safely: {type(exc).__name__}"],
            cached=False,
        )
        return (
            AgentFinding(
                agent_code="AG-12",
                status="unknown",
                duration_ms=elapsed_ms,
                risk_signal=None,
                confidence=None,
                unknowns=err_resp.unknowns,
                limitations=[CHROME_PRIVACY_NOTICE],
                summary=err_resp.reason,
            ),
            err_resp,
        )

    elapsed_ms = int((time.monotonic() - start) * 1000)
    evidence: list[EvidenceItem] = []
    if res.warning_type in {"lookalike", "phishing_intel"}:
        evidence.append(
            EvidenceItem(
                id=f"ev-{state.task_id}-chrome",
                label=f"Chrome {res.warning_type} warning",
                detail=res.reason,
                severity=res.risk_level,
                source="AG-12",
                reliability="A" if res.warning_type == "lookalike" else "B",
            )
        )

    risk_map = {"critical": 90.0, "high": 76.0, "medium": 48.0, "low": 15.0}
    risk_signal = risk_map.get(res.risk_level)
    status = "complete" if res.risk_level != "unknown" else "unknown"

    return (
        AgentFinding(
            agent_code="AG-12",
            status=status,
            duration_ms=elapsed_ms,
            risk_signal=risk_signal,
            confidence=res.confidence,
            evidence_citations=evidence,
            unknowns=res.unknowns or (["No fast-path match (no match != safe)."] if status == "unknown" else []),
            limitations=res.limitations,
            summary=f"{res.reason} [cached={res.cached}]",
        ),
        res,
    )


class ChromeProtectionAgent:
    """SpecialistAgentProtocol wrapper plugging Agent 12 into chrome_protection subgraph."""

    agent_code = "AG-12"

    def __init__(
        self,
        *,
        service: ChromeProtectionService | None = None,
        latency_budget_s: float = 2.5,
    ) -> None:
        self._service = service or ChromeProtectionService()
        self._latency_budget_s = latency_budget_s

    async def execute(self, state: OrchestratorState) -> AgentFinding:
        finding, _resp = await run_chrome_protection_agent(
            state,
            service=self._service,
            latency_budget_s=self._latency_budget_s,
        )
        return finding


def as_langgraph_node(**kwargs: Any):  # type: ignore[no-untyped-def]
    """Return a LangGraph node callable expecting {'state': OrchestratorState}."""

    async def _node(payload: dict[str, Any]) -> dict[str, Any]:
        finding, resp = await run_chrome_protection_agent(payload["state"], **kwargs)
        return {"finding": finding, "chrome_response": resp}

    return _node
