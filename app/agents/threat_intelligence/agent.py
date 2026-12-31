"""LangGraph-compatible node for Agent 7 (Threat Intelligence / AG-11)."""

from __future__ import annotations

import ipaddress
import time
from collections.abc import Callable, Sequence
from datetime import datetime, timezone
from typing import Any, Protocol
from urllib.parse import urlparse

from app.agents.orchestrator.schemas import AgentFinding, EvidenceItem, OrchestratorState
from app.agents.orchestrator.tools import ExecutionGuard
from app.agents.threat_intelligence.schemas import (
    NO_MATCH_IS_NOT_SAFE_NOTE,
    IndicatorKind,
    IndicatorQuery,
    SourceHit,
)
from app.agents.threat_intelligence.service import ThreatIntelligenceService
from app.agents.threat_intelligence.tools import indicator_sha256
from app.core.logging import scrub_text
from app.services.redaction_guard import redaction_guard

AuditEmitter = Callable[[dict[str, Any]], None]


class ThreatCacheRepositoryProtocol(Protocol):
    """Repository hook mirroring threat_sources & threat_indicators global cache tables."""

    def record_source_status(self, source_id: str, status: str, quota_note: str | None = None) -> None: ...

    def upsert_indicator(
        self,
        *,
        source_id: str,
        kind: IndicatorKind,
        indicator_digest: str,
        classification: str,
        risk_level: str,
        confidence_percent: float | None,
        is_stale: bool,
    ) -> None: ...


class InMemoryThreatCacheRepository:
    """In-memory mirror for threat_sources & threat_indicators (digest-only, zero raw secrets)."""

    def __init__(self) -> None:
        self.sources: dict[str, dict[str, str | None]] = {}
        self.indicators: dict[tuple[str, str], dict[str, Any]] = {}

    def record_source_status(self, source_id: str, status: str, quota_note: str | None = None) -> None:
        self.sources[source_id] = {
            "source_id": source_id,
            "status": status,
            "quota_note": scrub_text(quota_note) if quota_note else None,
            "last_synced_at": datetime.now(timezone.utc).isoformat(),
        }

    def upsert_indicator(
        self,
        *,
        source_id: str,
        kind: IndicatorKind,
        indicator_digest: str,
        classification: str,
        risk_level: str,
        confidence_percent: float | None,
        is_stale: bool,
    ) -> None:
        self.indicators[(kind, indicator_digest)] = {
            "source_id": source_id,
            "kind": kind,
            "indicator_digest": indicator_digest,
            "classification": scrub_text(classification),
            "risk_level": risk_level,
            "confidence_percent": confidence_percent,
            "is_stale": is_stale,
            "updated_at": datetime.now(timezone.utc).isoformat(),
        }


def _infer_indicator(state: OrchestratorState) -> tuple[str, IndicatorKind] | None:
    explicit = str(state.metadata.get("indicator", "")).strip()
    raw = explicit or state.sanitized_payload.strip()
    if not raw:
        return None

    kind_hint = str(state.metadata.get("indicator_kind", "")).lower()
    if kind_hint in {"domain", "url", "ip", "file_hash"}:
        return raw, kind_hint  # type: ignore[return-value]

    if raw.lower().startswith(("http://", "https://")):
        return raw, "url"

    try:
        ipaddress.ip_address(raw)
        return raw, "ip"
    except ValueError:
        pass

    if len(raw) in {32, 40, 64} and all(c in "0123456789abcdefABCDEF" for c in raw):
        return raw.lower(), "file_hash"

    if "." in raw and " " not in raw and "/" not in raw:
        return raw.lower(), "domain"

    parsed = urlparse(raw)
    if parsed.hostname:
        return parsed.hostname.lower(), "domain"

    return None


def resolve_multi_source_conflicts(hits: Sequence[SourceHit]) -> tuple[str | None, list[str]]:
    """Surface explicit disagreements across providers without suppressing malicious hits."""
    malicious = [h for h in hits if h.verdict == "malicious"]
    suspicious = [h for h in hits if h.verdict == "suspicious"]
    benign_or_info = [h for h in hits if h.verdict in {"clean_cache_only", "informational"}]
    conflicts: list[str] = []

    if malicious and benign_or_info:
        mal_names = ", ".join(sorted({h.source for h in malicious}))
        other_names = ", ".join(sorted({h.source for h in benign_or_info}))
        conflicts.append(
            f"Multi-source conflict: malicious hit from [{mal_names}] alongside "
            f"non-malicious/informational record(s) from [{other_names}]; "
            "malicious evidence is preserved for analyst review."
        )

    fresh_mal = [h for h in malicious if not h.freshness.is_stale]
    stale_mal = [h for h in malicious if h.freshness.is_stale]
    if fresh_mal and stale_mal:
        conflicts.append(
            "Freshness variance across malicious hits: combining recent and stale records."
        )

    dominant: str | None = None
    if malicious:
        dominant = "malicious"
    elif suspicious:
        dominant = "suspicious"
    elif benign_or_info:
        dominant = "informational"
    return dominant, conflicts


def _score_to_severity(score: float | None) -> str:
    if score is None:
        return "unknown"
    if score >= 80:
        return "critical"
    if score >= 60:
        return "high"
    if score >= 30:
        return "medium"
    return "low"


async def run_threat_intelligence_agent(
    state: OrchestratorState,
    *,
    service: ThreatIntelligenceService | None = None,
    indicator_repo: ThreatCacheRepositoryProtocol | None = None,
    audit_emitter: AuditEmitter | None = None,
    now: datetime | None = None,
) -> AgentFinding:
    """Convert OrchestratorState -> AgentFinding with quota hygiene, conflict checks, and audit safety."""
    guard = ExecutionGuard()
    start = time.monotonic()

    inferred = _infer_indicator(state)
    if inferred is None:
        return guard.make_unknown_finding(
            "AG-11",
            "No extractable domain, URL, IP, or file hash indicator supplied.",
            duration_ms=int((time.monotonic() - start) * 1000),
        )

    indicator_val, kind = inferred
    digest = indicator_sha256(indicator_val)
    active_service = service or ThreatIntelligenceService()

    try:
        output = active_service.query(
            IndicatorQuery(
                indicator=indicator_val,
                kind=kind,
                task_id=state.task_id,
                include_enrichment=bool(state.metadata.get("include_enrichment", False)),
            ),
            now=now,
        )
    except Exception as exc:  # noqa: BLE001
        return guard.make_failed_finding(
            "AG-11",
            exc,
            duration_ms=int((time.monotonic() - start) * 1000),
        )

    elapsed_ms = int((time.monotonic() - start) * 1000)
    dominant, conflicts = resolve_multi_source_conflicts(output.hits)

    # Persist source quota/health & digest-only indicator rows safely.
    if indicator_repo is not None:
        for err in output.provider_errors:
            src_status = "quota_limited" if err.code == "rate_limited" else err.code
            indicator_repo.record_source_status(err.source, src_status, err.message)
        for hit in output.hits:
            indicator_repo.record_source_status(
                hit.source,
                "stale" if hit.freshness.is_stale else "fresh",
                "cache_hit" if hit.freshness.cache_hit else None,
            )
        if output.matched:
            indicator_repo.upsert_indicator(
                source_id=output.hits[0].source,
                kind=kind,
                indicator_digest=digest,
                classification=dominant or "suspicious",
                risk_level=_score_to_severity(output.risk_signal),
                confidence_percent=output.confidence,
                is_stale=all(
                    h.freshness.is_stale
                    for h in output.hits
                    if h.verdict in {"malicious", "suspicious"}
                ),
            )

    # User-scoped metadata-only audit entry (zero raw indicator URLs or tokens).
    if audit_emitter is not None:
        audit_emitter(
            redaction_guard.redact_for_telemetry(
                {
                    "user_id": state.user_id,
                    "action": "agent.threat_intel.lookup",
                    "task_id": state.task_id,
                    "indicator_kind": kind,
                    "indicator_digest": digest,
                    "matched": output.matched,
                    "hit_count": len(output.hits),
                    "provider_error_count": len(output.provider_errors),
                    "conflicts": len(conflicts),
                }
            )
        )

    evidence: list[EvidenceItem] = [
        EvidenceItem(
            id=f"ev-{state.task_id}-{h.source}-{h.reference_id}",
            label=f"{h.source}: {h.verdict}",
            detail=scrub_text(
                f"{h.details} (weighted={h.weighted_score}, stale={h.freshness.is_stale}, "
                f"cache_hit={h.freshness.cache_hit})"
            ),
            severity=_score_to_severity(h.weighted_score) if h.verdict in {"malicious", "suspicious"} else "low",  # type: ignore[arg-type]
            source="AG-11",
            reliability=h.reliability_grade,
        )
        for h in output.hits
    ]

    unknowns = list(output.unknowns) + conflicts
    limitations = list(output.limitations)
    if NO_MATCH_IS_NOT_SAFE_NOTE not in limitations:
        limitations.append(NO_MATCH_IS_NOT_SAFE_NOTE)

    if output.matched:
        return AgentFinding(
            agent_code="AG-11",
            status="complete",
            duration_ms=elapsed_ms,
            risk_signal=output.risk_signal,
            confidence=output.confidence,
            evidence_citations=evidence,
            unknowns=unknowns,
            limitations=limitations,
            summary=f"{output.summary} [digest={digest}]",
        )

    return AgentFinding(
        agent_code="AG-11",
        status="unknown",
        duration_ms=elapsed_ms,
        risk_signal=None,
        confidence=None,
        evidence_citations=evidence,
        unknowns=unknowns or [NO_MATCH_IS_NOT_SAFE_NOTE],
        limitations=limitations,
        summary=f"{output.summary} [digest={digest}]",
    )


class ThreatIntelligenceAgent:
    """SpecialistAgentProtocol wrapper plugging AG-11 cleanly into workflow subgraphs."""

    agent_code = "AG-11"

    def __init__(
        self,
        *,
        service: ThreatIntelligenceService | None = None,
        indicator_repo: ThreatCacheRepositoryProtocol | None = None,
        audit_emitter: AuditEmitter | None = None,
    ) -> None:
        self._service = service or ThreatIntelligenceService()
        self._indicator_repo = indicator_repo
        self._audit_emitter = audit_emitter

    async def execute(self, state: OrchestratorState) -> AgentFinding:
        return await run_threat_intelligence_agent(
            state,
            service=self._service,
            indicator_repo=self._indicator_repo,
            audit_emitter=self._audit_emitter,
        )


def as_langgraph_node(**kwargs: Any):  # type: ignore[no-untyped-def]
    """Return a LangGraph node callable expecting {'state': OrchestratorState}."""

    async def _node(payload: dict[str, Any]) -> dict[str, Any]:
        finding = await run_threat_intelligence_agent(payload["state"], **kwargs)
        return {"finding": finding}

    return _node
