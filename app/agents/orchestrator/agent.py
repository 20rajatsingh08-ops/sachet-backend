"""Master AI Orchestrator: LangGraph StateGraph router, parallel fan-out, and resilient runner."""

from __future__ import annotations

import asyncio
import hashlib
import json
import re
import time
from collections.abc import Awaitable, Callable, Mapping
from datetime import datetime, timezone
from typing import Any, Literal, TypedDict

from app.agents.orchestrator.prompts import (
    MODALITY_CLASSIFIER_SYSTEM_PROMPT,
    MODALITY_CLASSIFIER_USER_TEMPLATE,
)
from app.agents.orchestrator.schemas import (
    NO_GUARANTEE_LIMITATION,
    AgentFinding,
    AgentStatus,
    EvidenceItem,
    FinalReportPayload,
    InputModality,
    OrchestratorState,
    RiskLevel,
    RiskSummary,
)
from app.agents.orchestrator.service import (
    AGENT_REGISTRY,
    AgentSpec,
    BudgetMode,
    can_run_agent,
    get_agent_spec,
)
from app.agents.orchestrator.tools import ExecutionGuard
from app.core.logging import get_logger, scrub_text
from app.integrations.llm_gateway import LLMGateway, LLMRequest

logger = get_logger("cyberguard.orchestrator")

VALID_MODALITIES: frozenset[str] = frozenset(
    {"url", "email", "sms", "media", "document", "ai_prompt"}
)

_URL_RE = re.compile(r"^\s*https?://\S+\s*$", re.IGNORECASE)
_EMAIL_HEADER_RE = re.compile(r"(?im)^(?:from|to|subject|reply-to|date|authentication-results):")
_EMAIL_ADDR_RE = re.compile(
    r"(?:\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b|\[EMAIL_REDACTED\])"
)
_SMS_CUE_RE = re.compile(
    r"(?i)\b(?:sms|otp|verification code|parcel|customs|reply stop|txt|gift card|urgent.*link)\b"
)
_MEDIA_EXT_RE = re.compile(r"(?i)\.(?:png|jpe?g|webp|gif|mp3|wav|ogg|m4a|mp4|webm|mov)\b")
_DOC_EXT_RE = re.compile(r"(?i)\.(?:pdf|docx?|xlsx?|pptx?|eml|txt|csv)\b")

AgentExecutor = Callable[[OrchestratorState, AgentSpec], Awaitable[AgentFinding]]
StepEventEmitter = Callable[[dict[str, Any]], None]


class GraphState(TypedDict, total=False):
    orchestrator_state: OrchestratorState
    plan: list[str]
    events: list[dict[str, Any]]
    final_report: FinalReportPayload


def make_idempotent_run_id(task_id: str, agent_code: str) -> str:
    """Deterministic run ID matching agent_runs persistence & retry idempotency."""
    raw = f"{task_id}:{agent_code}".encode("utf-8")
    return f"run_{hashlib.sha256(raw).hexdigest()[:16]}"


def classify_modality_deterministic(
    raw_input: str,
    metadata: Mapping[str, str | int | bool] | None = None,
) -> tuple[InputModality | None, str]:
    """Fast rule-based modality classifier (returns None when ambiguous)."""
    meta = {str(k).lower(): str(v).lower() for k, v in (metadata or {}).items()}
    hint = meta.get("modality", "")
    if hint in VALID_MODALITIES:
        return hint, "explicit_metadata_hint"  # type: ignore[return-value]

    mime = meta.get("mime_type", "") or meta.get("content_type", "")
    if mime.startswith(("image/", "audio/", "video/")):
        return "media", f"mime_prefix:{mime.split('/')[0]}"
    if mime in {"application/pdf", "text/plain", "message/rfc822"} or "officedocument" in mime:
        return "document", "mime_document"

    filename = meta.get("filename", "")
    if filename:
        if _MEDIA_EXT_RE.search(filename):
            return "media", "filename_media_ext"
        if _DOC_EXT_RE.search(filename):
            return "document", "filename_doc_ext"

    stripped = raw_input.strip()
    if _URL_RE.match(stripped):
        return "url", "url_regex"
    if _EMAIL_HEADER_RE.search(stripped) and _EMAIL_ADDR_RE.search(stripped):
        return "email", "email_headers"
    if len(stripped) <= 320 and _SMS_CUE_RE.search(stripped):
        return "sms", "sms_heuristics"
    if stripped and not _EMAIL_HEADER_RE.search(stripped):
        return "ai_prompt", "default_text_prompt"

    return None, "ambiguous"


def classify_modality(
    raw_input: str,
    metadata: Mapping[str, str | int | bool] | None = None,
    *,
    llm_gateway: LLMGateway | None = None,
) -> tuple[InputModality, str]:
    """Deterministic-first modality router with optional low-cost LLM fallback."""
    detected, reason = classify_modality_deterministic(raw_input, metadata)
    if detected is not None:
        return detected, reason

    if llm_gateway is not None:
        try:
            meta_json = json.dumps({k: str(v) for k, v in (metadata or {}).items()})
            resp = llm_gateway.invoke(
                LLMRequest(
                    system_prompt=MODALITY_CLASSIFIER_SYSTEM_PROMPT,
                    user_prompt=MODALITY_CLASSIFIER_USER_TEMPLATE.format(
                        metadata_json=meta_json,
                        sanitized_preview=raw_input[:400],
                    ),
                    expect_json=True,
                    max_tokens=120,
                    timeout_seconds=4.0,
                )
            )
            candidate = str((resp.parsed_json or {}).get("modality", "")).lower()
            if candidate in VALID_MODALITIES:
                return candidate, "llm_fallback"  # type: ignore[return-value]
        except Exception as exc:  # noqa: BLE001
            logger.warning(
                "orchestrator.classify.llm_fallback_failed",
                extra={"extra_fields": {"error": type(exc).__name__}},
            )

    return "ai_prompt", "fallback_default_prompt"


def _emit_step_event(
    *,
    task_id: str,
    agent_code: str,
    status: AgentStatus,
    duration_ms: int,
    summary: str,
    events: list[dict[str, Any]],
    emitter: StepEventEmitter | None,
) -> dict[str, Any]:
    spec = AGENT_REGISTRY.get(agent_code)
    event = {
        "run_id": make_idempotent_run_id(task_id, agent_code),
        "task_id": task_id,
        "agent_code": agent_code,
        "agent_name": spec.name if spec else agent_code,
        "status": status,
        "duration_ms": max(0, duration_ms),
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "summary": scrub_text(summary),
    }
    events.append(event)
    if emitter is not None:
        emitter(event)
    return event


async def _default_specialist_executor(state: OrchestratorState, spec: AgentSpec) -> AgentFinding:
    """Safe deterministic default finding when a real agent package isn't wired yet."""
    if spec.code == "AG-10":
        return AgentFinding(
            agent_code="AG-10",
            status="complete",
            duration_ms=2,
            risk_signal=None,
            confidence=95.0,
            evidence_citations=[],
            unknowns=[],
            limitations=["Automated pattern redaction may miss novel proprietary tokens."],
            summary="Input redacted prior to downstream specialist inspection.",
        )

    if spec.code == "AG-02" and state.modality == "url":
        guard = ExecutionGuard()
        normalized, blocked = guard.check_url_or_unknown("AG-02", state.sanitized_payload, duration_ms=5)
        if blocked is not None:
            return blocked
        is_phish = any(t in (normalized or "").lower() for t in ("micros0ft", "verify-auth", "bit.ly"))
        ev = [
            EvidenceItem(
                id=f"ev-{state.task_id}-url",
                label="Heuristic URL screening",
                detail="Lookalike/shortener cues checked; HTTPS alone does not prove trust.",
                severity="high" if is_phish else "low",
                source="AG-02",
            )
        ]
        return AgentFinding(
            agent_code="AG-02",
            status="complete",
            duration_ms=5,
            risk_signal=82.0 if is_phish else 15.0,
            confidence=80.0,
            evidence_citations=ev,
            unknowns=["Live redirect detonation requires isolated worker mode."],
            limitations=[NO_GUARANTEE_LIMITATION],
            summary="Suspicious URL pattern detected." if is_phish else "No obvious URL heuristic cue.",
        )

    if spec.code == "AG-11":
        return AgentFinding(
            agent_code="AG-11",
            status="unknown",
            duration_ms=3,
            risk_signal=None,
            confidence=None,
            evidence_citations=[],
            unknowns=["Live threat-intel feed lookup not configured in local stub."],
            limitations=[NO_GUARANTEE_LIMITATION, "No match in threat intel never means safe."],
            summary="Threat-intel correlation unavailable; preserved as unknown.",
        )

    if spec.code == "AG-12":
        return AgentFinding(
            agent_code="AG-12",
            status="complete",
            duration_ms=2,
            risk_signal=None,
            confidence=75.0,
            evidence_citations=[],
            unknowns=[],
            limitations=[NO_GUARANTEE_LIMITATION],
            summary="Verdict composed from available specialist findings.",
        )

    return AgentFinding(
        agent_code=spec.code,
        status="complete",
        duration_ms=2,
        risk_signal=10.0,
        confidence=65.0,
        evidence_citations=[],
        unknowns=[f"{spec.name} running deterministic baseline stub."],
        limitations=[NO_GUARANTEE_LIMITATION],
        summary=f"{spec.name} baseline check completed.",
    )


def _derive_risk_summary(findings: list[AgentFinding]) -> RiskSummary:
    signals = [f.risk_signal for f in findings if f.status == "complete" and f.risk_signal is not None]
    confs = [f.confidence for f in findings if f.status == "complete" and f.confidence is not None]
    has_uncertainty = any(f.status in {"unknown", "failed"} for f in findings)

    if not signals:
        return RiskSummary(
            risk_level="unknown",
            experimental_score=None,
            confidence_percent=None,
            confidence_band="unverified",
            trust_status="unknown",
        )

    peak = max(signals)
    avg_conf = round(sum(confs) / len(confs), 1) if confs else None
    if peak >= 80:
        level: RiskLevel = "critical"
    elif peak >= 60:
        level = "high"
    elif peak >= 30:
        level = "medium"
    else:
        level = "low"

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
        experimental_score=round(peak, 1),
        confidence_percent=avg_conf,
        confidence_band=conf_band,
        trust_status="evidence-only" if has_uncertainty or level in {"high", "critical"} else "verified",
    )


_SPECIALISTS_BY_MODALITY: dict[InputModality, tuple[str, ...]] = {
    "url": ("AG-02", "AG-11"),
    "email": ("AG-01", "AG-02", "AG-09", "AG-11"),
    "sms": ("AG-03", "AG-02", "AG-09", "AG-11"),
    "media": ("AG-04", "AG-05", "AG-06"),
    "document": ("AG-07",),
    "ai_prompt": ("AG-08", "AG-09"),
}


class MasterOrchestrator:
    """Executes AG-10 redaction -> parallel specialist fan-out -> sequential fan-in report."""

    def __init__(
        self,
        *,
        guard: ExecutionGuard | None = None,
        executors: Mapping[str, AgentExecutor] | None = None,
        llm_gateway: LLMGateway | None = None,
        emitter: StepEventEmitter | None = None,
        budget_mode: BudgetMode = "free",
        workers_available: bool = True,
        external_llm_enabled: bool = False,
        max_retries_per_agent: int = 1,
        timeout_override_s: float | None = None,
    ) -> None:
        self._guard = guard or ExecutionGuard()
        self._executors = dict(executors or {})
        self._llm_gateway = llm_gateway
        self._emitter = emitter
        self._budget_mode: BudgetMode = budget_mode
        self._workers_available = workers_available
        self._external_llm_enabled = external_llm_enabled
        self._max_retries = max(0, max_retries_per_agent)
        self._timeout_override_s = timeout_override_s

    async def _run_agent_resilient(
        self,
        state: OrchestratorState,
        code: str,
        events: list[dict[str, Any]],
    ) -> AgentFinding:
        spec = get_agent_spec(code)
        allowed, reason = can_run_agent(
            code,
            modality=state.modality,
            budget_mode=self._budget_mode,
            workers_available=self._workers_available,
            external_llm_enabled=self._external_llm_enabled,
        )
        if not allowed:
            finding = AgentFinding(
                agent_code=code,
                status="skipped",
                duration_ms=0,
                risk_signal=None,
                confidence=None,
                unknowns=[reason],
                limitations=[NO_GUARANTEE_LIMITATION],
                summary=f"Skipped: {reason}",
            )
            _emit_step_event(
                task_id=state.task_id,
                agent_code=code,
                status="skipped",
                duration_ms=0,
                summary=finding.summary,
                events=events,
                emitter=self._emitter,
            )
            return finding

        executor = self._executors.get(code, _default_specialist_executor)
        timeout_s = (
            self._timeout_override_s
            if self._timeout_override_s is not None
            else spec.timeout_ms / 1000.0
        )

        _emit_step_event(
            task_id=state.task_id,
            agent_code=code,
            status="running",
            duration_ms=0,
            summary=f"Starting {spec.name}.",
            events=events,
            emitter=self._emitter,
        )

        start = time.monotonic()
        last_exc: Exception | None = None

        for attempt in range(self._max_retries + 1):
            try:
                finding = await asyncio.wait_for(executor(state, spec), timeout=timeout_s)
                elapsed_ms = int((time.monotonic() - start) * 1000)
                finding = finding.model_copy(
                    update={"duration_ms": max(finding.duration_ms, elapsed_ms)}
                )
                _emit_step_event(
                    task_id=state.task_id,
                    agent_code=code,
                    status=finding.status,
                    duration_ms=finding.duration_ms,
                    summary=finding.summary,
                    events=events,
                    emitter=self._emitter,
                )
                return finding
            except TimeoutError as exc:
                last_exc = exc
                if attempt < self._max_retries:
                    continue
                elapsed_ms = int((time.monotonic() - start) * 1000)
                unknown = self._guard.make_unknown_finding(
                    code,
                    f"Timed out after {timeout_s:.2f}s ({attempt + 1} attempts).",
                    duration_ms=elapsed_ms,
                )
                _emit_step_event(
                    task_id=state.task_id,
                    agent_code=code,
                    status="unknown",
                    duration_ms=elapsed_ms,
                    summary=unknown.summary,
                    events=events,
                    emitter=self._emitter,
                )
                return unknown
            except Exception as exc:  # noqa: BLE001
                last_exc = exc
                if attempt < self._max_retries:
                    continue
                elapsed_ms = int((time.monotonic() - start) * 1000)
                failed = self._guard.make_failed_finding(code, exc, duration_ms=elapsed_ms)
                _emit_step_event(
                    task_id=state.task_id,
                    agent_code=code,
                    status="failed",
                    duration_ms=elapsed_ms,
                    summary=failed.summary,
                    events=events,
                    emitter=self._emitter,
                )
                return failed

        elapsed_ms = int((time.monotonic() - start) * 1000)
        return self._guard.make_failed_finding(code, last_exc or "Unknown error", duration_ms=elapsed_ms)

    def _absorb_finding(self, state: OrchestratorState, finding: AgentFinding) -> None:
        state.agent_statuses[finding.agent_code] = finding.status
        state.findings.append(finding)
        state.evidence_citations.extend(finding.evidence_citations)
        for u in finding.unknowns:
            if u not in state.unknowns:
                state.unknowns.append(u)
        for lim in finding.limitations:
            if lim not in state.limitations:
                state.limitations.append(lim)
        if finding.status == "failed":
            state.errors.append(f"{finding.agent_code}: {finding.summary}")

    async def run(
        self,
        *,
        task_id: str,
        user_id: str,
        raw_input: str,
        metadata: Mapping[str, str | int | bool] | None = None,
        workspace_id: str = "default",
    ) -> tuple[FinalReportPayload, OrchestratorState, list[dict[str, Any]]]:
        """Execute full workflow: redact -> classify -> parallel fan-out -> fan-in report."""
        events: list[dict[str, Any]] = []
        meta_dict: dict[str, str | int | bool] = dict(metadata or {})

        # Step 1: Mandatory AG-10 Privacy Redaction BEFORE classification or any specialist.
        redaction = self._guard.sanitize_input(raw_input)
        modality, route_reason = classify_modality(
            redaction.sanitized_text,
            meta_dict,
            llm_gateway=self._llm_gateway,
        )
        meta_dict["route_reason"] = route_reason
        meta_dict["redacted_count"] = redaction.total_count

        state = OrchestratorState(
            task_id=task_id,
            user_id=user_id,
            workspace_id=workspace_id,
            modality=modality,
            sanitized_payload=redaction.sanitized_text,
            metadata=meta_dict,
        )

        # Sequential AG-10 step (mandatory gate before parallel fan-out).
        ag10_finding = await self._run_agent_resilient(state, "AG-10", events)
        self._absorb_finding(state, ag10_finding)

        # Step 2: Parallel fan-out across independent modality specialists.
        specialists = _SPECIALISTS_BY_MODALITY[modality]
        fan_out_results = await asyncio.gather(
            *(self._run_agent_resilient(state, code, events) for code in specialists),
            return_exceptions=False,
        )
        for finding in fan_out_results:
            self._absorb_finding(state, finding)

        # Step 3: Sequential fan-in — Risk Assessment -> Explanation (AG-12) -> Optional Incident Notice.
        risk_summary = _derive_risk_summary(state.findings)
        ag12_finding = await self._run_agent_resilient(state, "AG-12", events)
        self._absorb_finding(state, ag12_finding)

        recommendations = ["Review supporting evidence and unknowns before acting."]
        if risk_summary.risk_level in {"high", "critical"}:
            state.human_approval_required = True
            recommendations.append(
                "High-risk signal detected: review manual Incident Response playbook (no automatic actions executed)."
            )
        if risk_summary.risk_level == "unknown":
            recommendations.append(
                "Verify manually through an independent official channel (unknown does not mean safe)."
            )

        state.completed_at = datetime.now(timezone.utc).isoformat()
        report = FinalReportPayload(
            id=f"rpt_{task_id}",
            task_id=task_id,
            title=f"{modality.replace('_', ' ').title()} Security Check",
            modality=modality,
            target_preview=scrub_text(redaction.sanitized_text[:120] or f"{modality} input"),
            risk_summary=risk_summary,
            confidence_percent=risk_summary.confidence_percent,
            evidence_citations=state.evidence_citations,
            unknowns=state.unknowns,
            limitations=state.limitations,
            recommendations=recommendations,
            agent_trace=state.findings,
        )
        return report, state, events


def build_langgraph_orchestrator(orchestrator: MasterOrchestrator | None = None) -> Any:
    """Build a compiled LangGraph StateGraph wrapping MasterOrchestrator when langgraph is installed."""
    from langgraph.graph import END, START, StateGraph  # type: ignore[import-not-found]

    active = orchestrator or MasterOrchestrator()

    async def run_node(graph_state: GraphState) -> GraphState:
        st = graph_state["orchestrator_state"]
        report, updated_state, events = await active.run(
            task_id=st.task_id,
            user_id=st.user_id,
            raw_input=st.sanitized_payload,
            metadata=st.metadata,
            workspace_id=st.workspace_id,
        )
        return {
            "orchestrator_state": updated_state,
            "events": events,
            "final_report": report,
        }

    graph = StateGraph(GraphState)
    graph.add_node("orchestrate", run_node)
    graph.add_edge(START, "orchestrate")
    graph.add_edge("orchestrate", END)
    return graph.compile()
