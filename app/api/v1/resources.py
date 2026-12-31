"""Incidents, Reports, History, and Extension endpoints."""

from fastapi import APIRouter, Depends, status

from app.core.security import AuthenticatedUser, get_current_user
from app.schemas.extension import (
    ExtensionCheckUrlRequest,
    ExtensionCheckUrlResponse,
    ExtensionConfigResponse,
    ExtensionSettingsPatchRequest,
)
from app.schemas.history import HistoryListResponse
from app.schemas.incidents import (
    CreateIncidentRequest,
    IncidentRecordSchema,
    IncidentsListResponse,
)
from app.schemas.reports import ReportDetailResponse
from app.services.workspace_service import workspace_service

incidents_router = APIRouter(prefix="/incidents", tags=["incidents"])
reports_router = APIRouter(prefix="/reports", tags=["reports"])
history_router = APIRouter(prefix="/history", tags=["history"])
threat_intel_router = APIRouter(prefix="/threat-intel", tags=["threat-intel"])
extension_router = APIRouter(prefix="/extension", tags=["extension"])


@incidents_router.get("", response_model=IncidentsListResponse)
async def list_incidents(
    user: AuthenticatedUser = Depends(get_current_user),
) -> IncidentsListResponse:
    return workspace_service.list_incidents(user.user_id)


@incidents_router.post("", response_model=IncidentRecordSchema, status_code=status.HTTP_201_CREATED)
async def create_incident(
    body: CreateIncidentRequest,
    user: AuthenticatedUser = Depends(get_current_user),
) -> IncidentRecordSchema:
    return workspace_service.create_incident(user.user_id, body)


@incidents_router.get("/{incident_id}", response_model=IncidentRecordSchema)
async def get_incident(
    incident_id: str,
    user: AuthenticatedUser = Depends(get_current_user),
) -> IncidentRecordSchema:
    return workspace_service.get_incident(user.user_id, incident_id)


@reports_router.get("/{report_id}", response_model=ReportDetailResponse)
async def get_report(
    report_id: str,
    user: AuthenticatedUser = Depends(get_current_user),
) -> ReportDetailResponse:
    return workspace_service.get_report(user.user_id, report_id)


@reports_router.delete("/{report_id}")
async def delete_report(
    report_id: str,
    user: AuthenticatedUser = Depends(get_current_user),
) -> dict[str, object]:
    return workspace_service.delete_report(user.user_id, report_id)


@history_router.get("", response_model=HistoryListResponse)
async def list_history(
    user: AuthenticatedUser = Depends(get_current_user),
) -> HistoryListResponse:
    return workspace_service.list_history(user.user_id)


@history_router.delete("")
async def purge_history(
    user: AuthenticatedUser = Depends(get_current_user),
) -> dict[str, bool]:
    return workspace_service.purge_history(user.user_id)


@history_router.delete("/{item_id}")
async def delete_history_item(
    item_id: str,
    user: AuthenticatedUser = Depends(get_current_user),
) -> dict[str, object]:
    return workspace_service.delete_report(user.user_id, item_id)


@threat_intel_router.get("")
async def list_threat_intel(
    _user: AuthenticatedUser = Depends(get_current_user),
) -> list[dict[str, object]]:
    return []


@extension_router.get("/settings", response_model=ExtensionConfigResponse)
async def get_extension_settings(
    user: AuthenticatedUser = Depends(get_current_user),
) -> ExtensionConfigResponse:
    return workspace_service.get_extension_settings(user.user_id)


@extension_router.patch("/settings", response_model=ExtensionConfigResponse)
async def patch_extension_settings(
    payload: ExtensionSettingsPatchRequest,
    user: AuthenticatedUser = Depends(get_current_user),
) -> ExtensionConfigResponse:
    return workspace_service.patch_extension_settings(user.user_id, payload)


@extension_router.post("/check-url", response_model=ExtensionCheckUrlResponse)
async def extension_check_url(
    body: ExtensionCheckUrlRequest,
) -> ExtensionCheckUrlResponse:
    return workspace_service.check_extension_url(body)
