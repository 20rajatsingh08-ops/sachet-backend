"""Dashboard summary endpoint."""

from fastapi import APIRouter, Depends

from app.core.security import AuthenticatedUser, get_current_user
from app.schemas.dashboard import DashboardResponse
from app.services.workspace_service import workspace_service

router = APIRouter(prefix="/dashboard", tags=["dashboard"])


@router.get("", response_model=DashboardResponse)
async def get_dashboard(
    user: AuthenticatedUser = Depends(get_current_user),
) -> DashboardResponse:
    return workspace_service.get_dashboard(user.user_id)
