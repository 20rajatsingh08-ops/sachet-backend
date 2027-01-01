"""Persistence & API bridge connecting MasterOrchestrator to PostgreSQL (RLS) and /api/v1/*."""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any
from uuid import uuid4

from app.agents.orchestrator.agent import MasterOrchestrator, make_idempotent_run_id
from app.agents.orchestrator.schemas import FinalReportPayload, OrchestratorState
from app.core.logging import get_logger, scrub_text
from app.schemas.extension import ExtensionCheckUrlRequest, ExtensionCheckUrlResponse
from app.schemas.incidents import (
    CreateIncidentRequest,
    IncidentRecordSchema,
    PlaybookStepSchema,
)
from app.schemas.privacy import PrivacyCheckRequest, PrivacyCheckResponse
from app.schemas.reports import (
    ReportAgentTraceSchema,
    ReportDetailResponse,
    ReportEvidenceSchema,
)
from app.schemas.scans import (
    EmailScanRequest,
    MessageScanRequest,
    ScanResultResponse,
    UrlScanRequest,
)
from app.services.idempotency import idempotency_store
from app.services.redaction_guard import redaction_guard
from app.services.workspace_service import workspace_service
from app.workflows.contracts import deduplicate_evidence

logger = get_logger("cyberguard.orchestrator.service")

# Export/report style references strictly use CSS :root variables (zero hardcoded hex values).
REPORT_STYLE_TOKENS = {
    "surface": "var(--surface-1)",
    "textPrimary": "var(--text-primary)",
    "textMuted": "var(--text-muted)",
    "border": "var(--border-subtle)",
    "accent": "var(--accent-cyan)",
    "danger": "var(--danger)",
}


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _safe_uuid(raw: str) -> uuid.UUID:
    try:
        return uuid.UUID(raw)
    except ValueError:
        return uuid.uuid5(uuid.NAMESPACE_URL, f"cyberguard:{raw}")


@dataclass(frozen=True)
class PersistenceBundle:
    """Normalized payloads matching the 5 persisted orchestrator tables + append-only audit log."""

    scan: dict[str, Any]
    agent_runs: list[dict[str, Any]]
    agent_findings: list[dict[str, Any]]
    risk_assessment: dict[str, Any]
    security_report: dict[str, Any]
    audit_event: dict[str, Any]
    style_tokens: dict[str, str] = field(default_factory=lambda: dict(REPORT_STYLE_TOKENS))


def build_persistence_bundle(
    *,
    user_id: str,
    report: FinalReportPayload,
    state: OrchestratorState,
) -> PersistenceBundle:
    """Convert orchestrator outputs into secret-scrubbed DB rows (deduplicated evidence)."""
    scan_uuid = _safe_uuid(report.task_id)
    user_uuid = _safe_uuid(user_id)
    deduped_evidence = deduplicate_evidence(report.evidence_citations)
    now_ts = datetime.now(timezone.utc)

    scanner_map = {
        "url": "website",
        "email": "email",
        "sms": "message",
        "media": "media",
        "document": "media",
        "ai_prompt": "message",
    }
    scanner = scanner_map.get(report.modality, "website")

    scan_row = {
        "id": str(scan_uuid),
        "user_id": str(user_uuid),
        "task_id": report.task_id,
        "modality": report.modality,
        "transport": str(state.metadata.get("transport", "polling")),
        "status": "complete" if not state.errors else "partial",
        "target_preview": redaction_guard.redact(report.target_preview).sanitized_text[:512],
        "masked_token_count": int(state.metadata.get("redacted_count", 0)),
        "completed_at": now_ts.isoformat(),
    }

    agent_runs: list[dict[str, Any]] = []
    agent_findings: list[dict[str, Any]] = []

    for finding in report.agent_trace:
        run_key = make_idempotent_run_id(report.task_id, finding.agent_code)
        run_uuid = _safe_uuid(run_key)
        agent_runs.append(
            {
                "id": str(run_uuid),
                "user_id": str(user_uuid),
                "scan_id": str(scan_uuid),
                "agent_code": finding.agent_code,
                "agent_name": finding.agent_code,
                "status": finding.status,
                "duration_ms": finding.duration_ms,
                "model_tier": "free_local",
                "error_code": "agent_error" if finding.status == "failed" else None,
            }
        )
        deduped_finding_ev = [
            redaction_guard.redact_for_telemetry(ev.model_dump())
            for ev in deduplicate_evidence(finding.evidence_citations)
        ]
        agent_findings.append(
            {
                "id": str(_safe_uuid(f"{run_key}:finding")),
                "user_id": str(user_uuid),
                "agent_run_id": str(run_uuid),
                "label": scrub_text(f"{finding.agent_code} {finding.status}")[:160],
                "summary": redaction_guard.redact(finding.summary).sanitized_text,
                "severity": "unknown" if finding.status in {"unknown", "failed"} else report.risk_summary.risk_level,
                "confidence_percent": finding.confidence,
                "evidence_citations": deduped_finding_ev,
                "unknowns": [redaction_guard.redact(u).sanitized_text for u in finding.unknowns],
                "limitations": [redaction_guard.redact(lim).sanitized_text for lim in finding.limitations],
            }
        )

    risk_row = {
        "id": str(_safe_uuid(f"{report.task_id}:risk")),
        "user_id": str(user_uuid),
        "scan_id": str(scan_uuid),
        "risk_level": report.risk_summary.risk_level,
        "experimental_score": report.risk_summary.experimental_score,
        "score_formula_version": report.risk_summary.score_formula_version[:32],
        "confidence_percent": report.risk_summary.confidence_percent,
        "confidence_band": report.risk_summary.confidence_band,
        "trust_status": report.risk_summary.trust_status,
        "component_scores": dict(report.risk_summary.component_scores),
    }

    report_row = {
        "id": str(_safe_uuid(report.id)),
        "user_id": str(user_uuid),
        "scan_id": str(scan_uuid),
        "title": scrub_text(report.title)[:200],
        "scanner": scanner,
        "target_preview": scan_row["target_preview"],
        "risk_level": report.risk_summary.risk_level,
        "confidence_percent": report.confidence_percent,
        "confidence_band": report.risk_summary.confidence_band,
        "trust_status": report.risk_summary.trust_status,
        "executive_summary": redaction_guard.redact(
            f"{report.title}: risk_level={report.risk_summary.risk_level}."
        ).sanitized_text,
        "evidence": [redaction_guard.redact_for_telemetry(ev.model_dump()) for ev in deduped_evidence],
        "unknowns": [redaction_guard.redact(u).sanitized_text for u in report.unknowns],
        "limitations": [redaction_guard.redact(lim).sanitized_text for lim in report.limitations],
        "recommendations": [redaction_guard.redact(r).sanitized_text for r in report.recommendations],
    }

    audit_row = {
        "user_id": str(user_uuid),
        "action": "orchestrator.scan.completed",
        "resource_type": "security_report",
        "resource_id": report.id,
        "request_id": report.task_id,
        "metadata_json": redaction_guard.redact_for_telemetry(
            {
                "modality": report.modality,
                "risk_level": report.risk_summary.risk_level,
                "agent_count": len(agent_runs),
                "evidence_count": len(deduped_evidence),
                "masked_token_count": scan_row["masked_token_count"],
                "human_approval_required": state.human_approval_required,
            }
        ),
    }

    return PersistenceBundle(
        scan=scan_row,
        agent_runs=agent_runs,
        agent_findings=agent_findings,
        risk_assessment=risk_row,
        security_report=report_row,
        audit_event=audit_row,
    )


def _to_report_detail(
    report: FinalReportPayload,
    bundle: PersistenceBundle,
) -> ReportDetailResponse:
    """Convert orchestrator report + persistence bundle into ReportDetailResponse."""
    status_map = {
        "complete": "complete",
        "skipped": "skipped",
        "unknown": "unknown",
        "failed": "error",
        "pending": "unknown",
        "running": "unknown",
    }
    raw_scanner = str(bundle.security_report.get("scanner", "website"))
    scanner = raw_scanner if raw_scanner in {"website", "message", "email", "media"} else "website"
    evidence_items = [
        ReportEvidenceSchema(
            id=str(ev.get("id", f"ev-{idx}")),
            label=str(ev.get("label", "Evidence")),
            detail=str(ev.get("detail", "")),
            severity=ev.get("severity", "unknown"),
        )
        for idx, ev in enumerate(bundle.security_report.get("evidence", []), start=1)
    ]
    agent_trace = [
        ReportAgentTraceSchema(
            id=make_idempotent_run_id(report.task_id, finding.agent_code),
            agent=finding.agent_code,
            status=status_map.get(finding.status, "unknown"),  # type: ignore[arg-type]
            durationMs=finding.duration_ms,
            finding=redaction_guard.redact(finding.summary).sanitized_text,
        )
        for finding in report.agent_trace
    ]
    return ReportDetailResponse(
        id=report.id,
        title=str(bundle.security_report["title"]),
        scanner=scanner,  # type: ignore[arg-type]
        targetPreview=str(bundle.security_report["target_preview"]),
        riskLevel=report.risk_summary.risk_level,
        confidencePercent=report.confidence_percent,
        confidenceBand=report.risk_summary.confidence_band,
        trustStatus=report.risk_summary.trust_status,
        createdAt=str(bundle.scan["completed_at"]),
        executiveSummary=str(bundle.security_report["executive_summary"]),
        evidence=evidence_items,
        unknowns=list(bundle.security_report.get("unknowns", [])),
        limitations=list(bundle.security_report.get("limitations", [])),
        recommendations=list(bundle.security_report.get("recommendations", [])),
        agentTrace=agent_trace,
    )


class InMemoryOrchestratorStore:
    """User-scoped in-memory mirror enforcing tenant isolation (same semantics as RLS)."""

    def __init__(self) -> None:
        self._bundles: dict[str, tuple[str, PersistenceBundle]] = {}

    def save(self, user_id: str, bundle: PersistenceBundle) -> None:
        task_id = str(bundle.scan["task_id"])
        self._bundles[task_id] = (user_id, bundle)

    def get(self, task_id: str, *, user_id: str) -> PersistenceBundle | None:
        entry = self._bundles.get(task_id)
        if entry is None:
            return None
        owner_id, bundle = entry
        if owner_id != user_id:
            raise PermissionError("Cross-user access denied by tenant isolation.")
        return bundle

    def list_for_user(self, user_id: str) -> list[PersistenceBundle]:
        return [bundle for owner, bundle in self._bundles.values() if owner == user_id]


class PostgresOrchestratorPersister:
    """Persists PersistenceBundle inside an RLS-scoped SQLAlchemy async transaction."""

    def __init__(self, session_factory: Any) -> None:
        self._session_factory = session_factory

    async def save(self, user_id: str, bundle: PersistenceBundle) -> None:
        from sqlalchemy import text

        from app.database.models import (
            AgentFindingModel,
            AgentRunModel,
            AuditLogModel,
            RiskAssessmentModel,
            ScanModel,
            SecurityReportModel,
        )

        user_uuid = _safe_uuid(user_id)
        async with self._session_factory() as session:
            async with session.begin():
                # Enforce PostgreSQL Row-Level Security claim inside this transaction.
                await session.execute(
                    text("SELECT set_config('app.current_user_id', :uid, true)"),
                    {"uid": str(user_uuid)},
                )
                session.add(
                    ScanModel(
                        id=uuid.UUID(bundle.scan["id"]),
                        user_id=user_uuid,
                        task_id=bundle.scan["task_id"],
                        modality=bundle.scan["modality"],
                        transport=bundle.scan["transport"],
                        status=bundle.scan["status"],
                        target_preview=bundle.scan["target_preview"],
                        masked_token_count=bundle.scan["masked_token_count"],
                        completed_at=datetime.fromisoformat(bundle.scan["completed_at"]),
                    )
                )
                for run in bundle.agent_runs:
                    session.add(
                        AgentRunModel(
                            id=uuid.UUID(run["id"]),
                            user_id=user_uuid,
                            scan_id=uuid.UUID(run["scan_id"]),
                            agent_code=run["agent_code"],
                            agent_name=run["agent_name"],
                            status=run["status"],
                            duration_ms=run["duration_ms"],
                            model_tier=run["model_tier"],
                            error_code=run["error_code"],
                        )
                    )
                for finding in bundle.agent_findings:
                    session.add(
                        AgentFindingModel(
                            id=uuid.UUID(finding["id"]),
                            user_id=user_uuid,
                            agent_run_id=uuid.UUID(finding["agent_run_id"]),
                            label=finding["label"],
                            summary=finding["summary"],
                            severity=finding["severity"],
                            confidence_percent=finding["confidence_percent"],
                            evidence_citations=finding["evidence_citations"],
                            unknowns=finding["unknowns"],
                            limitations=finding["limitations"],
                        )
                    )
                session.add(
                    RiskAssessmentModel(
                        id=uuid.UUID(bundle.risk_assessment["id"]),
                        user_id=user_uuid,
                        scan_id=uuid.UUID(bundle.risk_assessment["scan_id"]),
                        risk_level=bundle.risk_assessment["risk_level"],
                        experimental_score=bundle.risk_assessment["experimental_score"],
                        score_formula_version=bundle.risk_assessment["score_formula_version"],
                        confidence_percent=bundle.risk_assessment["confidence_percent"],
                        confidence_band=bundle.risk_assessment["confidence_band"],
                        trust_status=bundle.risk_assessment["trust_status"],
                        component_scores=bundle.risk_assessment["component_scores"],
                    )
                )
                session.add(
                    SecurityReportModel(
                        id=uuid.UUID(bundle.security_report["id"]),
                        user_id=user_uuid,
                        scan_id=uuid.UUID(bundle.security_report["scan_id"]),
                        title=bundle.security_report["title"],
                        scanner=bundle.security_report["scanner"],
                        target_preview=bundle.security_report["target_preview"],
                        risk_level=bundle.security_report["risk_level"],
                        confidence_percent=bundle.security_report["confidence_percent"],
                        confidence_band=bundle.security_report["confidence_band"],
                        trust_status=bundle.security_report["trust_status"],
                        executive_summary=bundle.security_report["executive_summary"],
                        evidence=bundle.security_report["evidence"],
                        unknowns=bundle.security_report["unknowns"],
                        limitations=bundle.security_report["limitations"],
                        recommendations=bundle.security_report["recommendations"],
                    )
                )
                session.add(
                    AuditLogModel(
                        user_id=user_uuid,
                        action=bundle.audit_event["action"],
                        resource_type=bundle.audit_event["resource_type"],
                        resource_id=bundle.audit_event["resource_id"],
                        request_id=bundle.audit_event["request_id"],
                        metadata_json=bundle.audit_event["metadata_json"],
                    )
                )


class OrchestratorService:
    """High-level orchestration + persistence bridge backing /api/v1/* endpoints."""

    def __init__(
        self,
        *,
        orchestrator: MasterOrchestrator | None = None,
        store: InMemoryOrchestratorStore | None = None,
        pg_persister: PostgresOrchestratorPersister | None = None,
    ) -> None:
        self._orchestrator = orchestrator or MasterOrchestrator()
        self.store = store or InMemoryOrchestratorStore()
        self._pg = pg_persister

    async def execute_and_persist(
        self,
        *,
        task_id: str,
        user_id: str,
        raw_input: str,
        metadata: dict[str, str | int | bool] | None = None,
        workspace_id: str = "default",
    ) -> tuple[FinalReportPayload, PersistenceBundle]:
        report, state, _events = await self._orchestrator.run(
            task_id=task_id,
            user_id=user_id,
            raw_input=raw_input,
            metadata=metadata,
            workspace_id=workspace_id,
        )
        bundle = build_persistence_bundle(user_id=user_id, report=report, state=state)
        self.store.save(user_id, bundle)
        workspace_service.record_report(
            user_id,
            _to_report_detail(report, bundle),
            task_id=task_id,
            masked_tokens=int(bundle.scan["masked_token_count"]),
        )
        if self._pg is not None:
            await self._pg.save(user_id, bundle)

        logger.info(
            "orchestrator.persisted",
            extra={
                "extra_fields": {
                    "task_id": task_id,
                    "modality": report.modality,
                    "risk_level": report.risk_summary.risk_level,
                    "masked_token_count": bundle.scan["masked_token_count"],
                }
            },
        )
        return report, bundle

    async def scan_url(
        self,
        user_id: str,
        body: UrlScanRequest,
        *,
        idempotency_key: str | None = None,
    ) -> ScanResultResponse:
        cached = idempotency_store.get(user_id, idempotency_key)
        if isinstance(cached, ScanResultResponse):
            return cached

        task_id = f"web_{uuid4().hex[:8]}"
        report, bundle = await self.execute_and_persist(
            task_id=task_id,
            user_id=user_id,
            raw_input=body.url.strip(),
            metadata={"modality": "url", **body.metadata},
        )
        response = ScanResultResponse(
            taskId=task_id,
            reportId=report.id,
            scanner="website",
            riskLevel=report.risk_summary.risk_level,
            confidencePercent=report.confidence_percent,
            confidenceBand=report.risk_summary.confidence_band,
            trustStatus=report.risk_summary.trust_status,
            headline=report.title,
            summary=str(bundle.security_report["executive_summary"]),
            unknowns=report.unknowns,
            limitations=report.limitations,
            recommendations=report.recommendations,
            evidence_citations=[ev.label for ev in report.evidence_citations],
            maskedCount=int(bundle.scan["masked_token_count"]),
            createdAt=_now_iso(),
        )
        idempotency_store.set(user_id, idempotency_key, response)
        return response

    async def scan_message(self, user_id: str, body: MessageScanRequest) -> ScanResultResponse:
        task_id = f"msg_{uuid4().hex[:8]}"
        report, bundle = await self.execute_and_persist(
            task_id=task_id,
            user_id=user_id,
            raw_input=body.content,
            metadata={"modality": "sms", "channel": body.channel},
        )
        return ScanResultResponse(
            taskId=task_id,
            reportId=report.id,
            scanner="message",
            riskLevel=report.risk_summary.risk_level,
            confidencePercent=report.confidence_percent,
            confidenceBand=report.risk_summary.confidence_band,
            trustStatus=report.risk_summary.trust_status,
            headline=report.title,
            summary=str(bundle.security_report["executive_summary"]),
            unknowns=report.unknowns,
            limitations=report.limitations,
            recommendations=report.recommendations,
            evidence_citations=[ev.label for ev in report.evidence_citations],
            maskedCount=int(bundle.scan["masked_token_count"]),
            createdAt=_now_iso(),
        )

    async def scan_email(self, user_id: str, body: EmailScanRequest) -> ScanResultResponse:
        task_id = f"eml_{uuid4().hex[:8]}"
        combined = f"From: {body.sender}\nReply-To: {body.replyTo or ''}\nSubject: {body.subject}\n\n{body.body}"
        report, bundle = await self.execute_and_persist(
            task_id=task_id,
            user_id=user_id,
            raw_input=combined,
            metadata={"modality": "email"},
        )
        return ScanResultResponse(
            taskId=task_id,
            reportId=report.id,
            scanner="email",
            riskLevel=report.risk_summary.risk_level,
            confidencePercent=report.confidence_percent,
            confidenceBand=report.risk_summary.confidence_band,
            trustStatus=report.risk_summary.trust_status,
            headline=report.title,
            summary=str(bundle.security_report["executive_summary"]),
            unknowns=report.unknowns,
            limitations=report.limitations,
            recommendations=report.recommendations,
            evidence_citations=[ev.label for ev in report.evidence_citations],
            maskedCount=int(bundle.scan["masked_token_count"]),
            createdAt=_now_iso(),
        )

    async def check_privacy(self, user_id: str, body: PrivacyCheckRequest) -> PrivacyCheckResponse:
        redaction = redaction_guard.redact(body.content)
        task_id = f"prv_{uuid4().hex[:8]}"
        await self.execute_and_persist(
            task_id=task_id,
            user_id=user_id,
            raw_input=body.content,
            metadata={"modality": "ai_prompt"},
        )
        return PrivacyCheckResponse(
            sanitizedText=redaction.sanitized_text,
            entityCount=redaction.total_count,
            categoriesFound=list(redaction.categories),
            zeroRetentionConfirmed=True,
            unknownSections=[],
            saferPrompt=redaction.safer_prompt,
        )

    async def create_incident(self, user_id: str, body: CreateIncidentRequest) -> IncidentRecordSchema:
        task_id = f"inc_{uuid4().hex[:8]}"
        report, _bundle = await self.execute_and_persist(
            task_id=task_id,
            user_id=user_id,
            raw_input=body.notes or body.title,
            metadata={"modality": "email", "incident_type": body.incidentType},
        )
        playbook = [
            PlaybookStepSchema(
                id=f"{task_id}-step-{idx}",
                label=step[:120],
                detail="Manual user action required (SACHET never executes account or payment changes).",
                status="todo",
            )
            for idx, step in enumerate(report.recommendations, start=1)
        ]
        return IncidentRecordSchema(
            id=f"inc-{uuid4().hex[:6]}",
            title=redaction_guard.redact(body.title.strip()).sanitized_text,
            summary=redaction_guard.redact(body.notes.strip() or report.title).sanitized_text,
            severity=body.severity,
            status="open",
            source=body.incidentType,
            detectedAt="Just now",
            confidencePercent=report.confidence_percent or 75.0,
            affectedAsset=redaction_guard.redact(body.affectedAsset.strip() or "unspecified").sanitized_text,
            playbook=playbook,
            reportId=report.id,
        )

    async def check_extension_url(
        self,
        user_id: str,
        body: ExtensionCheckUrlRequest,
    ) -> ExtensionCheckUrlResponse:
        task_id = f"ext_{uuid4().hex[:8]}"
        report, _bundle = await self.execute_and_persist(
            task_id=task_id,
            user_id=user_id,
            raw_input=body.url.strip(),
            metadata={"modality": "url", "source": body.source},
        )
        return ExtensionCheckUrlResponse(
            normalizedUrl=scrub_text(body.url.strip()),
            riskLevel=report.risk_summary.risk_level,
            confidencePercent=report.confidence_percent,
            trustStatus=report.risk_summary.trust_status,
            verdict=f"Chrome check completed: risk_level='{report.risk_summary.risk_level}' (no match != safe).",
            checkedAt=_now_iso(),
        )


orchestrator_service = OrchestratorService()
