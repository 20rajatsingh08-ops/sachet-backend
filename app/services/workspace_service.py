"""User-scoped workspace service for incidents, reports, history, and extension."""

from __future__ import annotations

from datetime import datetime, timezone
from uuid import uuid4

from fastapi import HTTPException, status

from app.core.logging import scrub_text
from app.core.telemetry import telemetry_tracer
from app.schemas.dashboard import DashboardResponse
from app.schemas.extension import (
    ExtensionCheckUrlRequest,
    ExtensionCheckUrlResponse,
    ExtensionConfigResponse,
    ExtensionSettingsFlags,
    ExtensionSettingsPatchRequest,
)
from app.schemas.history import HistoryListResponse
from app.schemas.incidents import (
    CreateIncidentRequest,
    IncidentRecordSchema,
    IncidentsListResponse,
    PlaybookStepSchema,
)
from app.schemas.reports import ReportDetailResponse


class WorkspaceService:
    """In-memory user-scoped service mirror ready for SQLAlchemy repository swap."""

    def __init__(self) -> None:
        self._incidents: dict[str, tuple[str, IncidentRecordSchema]] = {}
        self._reports: dict[str, tuple[str, ReportDetailResponse]] = {}
        self._extension_settings: dict[str, ExtensionConfigResponse] = {}
        self._audit_events: list[dict[str, str]] = []

    def _audit(self, user_id: str, action: str, resource_id: str) -> None:
        self._audit_events.append(
            {
                "user_id": user_id,
                "action": action,
                "resource_id": resource_id,
                "timestamp": datetime.now(timezone.utc).isoformat(),
            }
        )

    def get_dashboard(self, _user_id: str) -> DashboardResponse:
        return DashboardResponse(
            securityScore=94,
            kpis=[],
            alerts=[],
            integrations=[],
            telemetry=telemetry_tracer.get_summary_metrics(),
            generatedAt=datetime.now(timezone.utc).isoformat(),
        )

    def create_incident(self, user_id: str, body: CreateIncidentRequest) -> IncidentRecordSchema:
        inc_id = f"inc-{uuid4().hex[:6]}"
        record = IncidentRecordSchema(
            id=inc_id,
            title=scrub_text(body.title.strip()),
            summary=scrub_text(body.notes.strip() or f"{body.incidentType} incident logged."),
            severity=body.severity,
            status="open",
            source=body.incidentType,
            detectedAt="Just now",
            confidencePercent=80,
            affectedAsset=scrub_text(body.affectedAsset.strip() or "unspecified"),
            reportId="rpt-phish-001",
            playbook=[
                PlaybookStepSchema(
                    id=f"{inc_id}-1",
                    label="Verify impact manually",
                    detail="SACHET never performs automatic account or financial changes.",
                    status="todo",
                )
            ],
        )
        self._incidents[inc_id] = (user_id, record)
        self._audit(user_id, "incident.create", inc_id)
        return record

    def get_incident(self, user_id: str, incident_id: str) -> IncidentRecordSchema:
        entry = self._incidents.get(incident_id)
        if not entry:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Incident not found.")
        owner_id, record = entry
        if owner_id != user_id:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Access denied.")
        return record

    def list_incidents(self, user_id: str) -> IncidentsListResponse:
        items = [rec for owner, rec in self._incidents.values() if owner == user_id]
        return IncidentsListResponse(items=items, total=len(items))

    def get_report(self, user_id: str, report_id: str) -> ReportDetailResponse:
        entry = self._reports.get(report_id)
        if not entry:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Report not found.")
        owner_id, report = entry
        if owner_id != user_id:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Access denied.")
        return report

    def delete_report(self, user_id: str, report_id: str) -> dict[str, object]:
        entry = self._reports.get(report_id)
        if not entry:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Report not found.")
        owner_id, _ = entry
        if owner_id != user_id:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Access denied.")
        self._reports.pop(report_id, None)
        self._audit(user_id, "report.delete", report_id)
        return {"deleted": True, "id": report_id}

    def list_history(self, _user_id: str) -> HistoryListResponse:
        return HistoryListResponse(
            items=[],
            total=0,
            retentionPolicy="Zero raw secrets stored; masked previews retained per user setting.",
        )

    def purge_history(self, user_id: str) -> dict[str, bool]:
        for rid in [k for k, (owner, _) in self._reports.items() if owner == user_id]:
            self._reports.pop(rid, None)
        self._audit(user_id, "history.purge", user_id)
        return {"purged": True}

    def get_extension_settings(self, user_id: str) -> ExtensionConfigResponse:
        existing = self._extension_settings.get(user_id)
        if existing:
            return existing
        default_cfg = ExtensionConfigResponse(
            installed=True,
            manifestVersion="V3",
            version="0.1.0",
            lastHeartbeat="Just now",
            permissions=["activeTab", "storage", "declarativeNetRequest"],
            blockedToday=0,
            settings=ExtensionSettingsFlags(),
        )
        self._extension_settings[user_id] = default_cfg
        return default_cfg

    def patch_extension_settings(
        self, user_id: str, patch: ExtensionSettingsPatchRequest
    ) -> ExtensionConfigResponse:
        current = self.get_extension_settings(user_id)
        updated_flags = ExtensionSettingsFlags(
            blockLookalikes=patch.blockLookalikes
            if patch.blockLookalikes is not None
            else current.settings.blockLookalikes,
            warnDownloads=patch.warnDownloads
            if patch.warnDownloads is not None
            else current.settings.warnDownloads,
            localPreScreening=patch.localPreScreening
            if patch.localPreScreening is not None
            else current.settings.localPreScreening,
        )
        updated = current.model_copy(
            update={
                "installed": patch.installed if patch.installed is not None else current.installed,
                "lastHeartbeat": "Just now",
                "settings": updated_flags,
            }
        )
        self._extension_settings[user_id] = updated
        self._audit(user_id, "extension.settings.patch", user_id)
        return updated

    def check_extension_url(self, body: ExtensionCheckUrlRequest) -> ExtensionCheckUrlResponse:
        safe_url = scrub_text(body.url.strip())
        is_phish = any(tok in safe_url.lower() for tok in ("micros0ft", "verify-auth", "bit.ly"))
        return ExtensionCheckUrlResponse(
            normalizedUrl=safe_url,
            riskLevel="critical" if is_phish else "unknown",
            confidencePercent=95 if is_phish else None,
            trustStatus="evidence-only" if is_phish else "unverified",
            verdict=(
                "Lookalike phishing indicators detected."
                if is_phish
                else "No match in preview feed (no match != safe)."
            ),
            checkedAt=datetime.now(timezone.utc).isoformat(),
        )


workspace_service = WorkspaceService()
