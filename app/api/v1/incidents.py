"""Incident Response endpoints wired through MasterOrchestrator + ownership guards."""

from fastapi import APIRouter, Depends, status

from app.core.security import AuthenticatedUser, get_current_user
from app.schemas.incidents import (
    CreateIncidentRequest,
    IncidentRecordSchema,
    IncidentsListResponse,
)
from app.services.orchestrator_service import orchestrator_service
from app.services.workspace_service import workspace_service

router = APIRouter(prefix="/incidents", tags=["incidents"])


@router.get("", response_model=IncidentsListResponse)
async def list_incidents(
    user: AuthenticatedUser = Depends(get_current_user),
) -> IncidentsListResponse:
    return workspace_service.list_incidents(user.user_id)


@router.post("", response_model=IncidentRecordSchema, status_code=status.HTTP_201_CREATED)
async def create_incident(
    body: CreateIncidentRequest,
    user: AuthenticatedUser = Depends(get_current_user),
) -> IncidentRecordSchema:
    record = await orchestrator_service.create_incident(user.user_id, body)
    # Mirror in workspace_service for GET /incidents and cross-user 403/404 lookup consistency.
    workspace_service._incidents[record.id] = (user.user_id, record)  # noqa: SLF001
    return record


@router.get("/{incident_id}", response_model=IncidentRecordSchema)
async def get_incident(
    incident_id: str,
    user: AuthenticatedUser = Depends(get_current_user),
) -> IncidentRecordSchema:
    return workspace_service.get_incident(user.user_id, incident_id)
