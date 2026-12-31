"""Privacy Guardian endpoint wired through MasterOrchestrator."""

from fastapi import APIRouter, Depends, HTTPException, status

from app.core.security import AuthenticatedUser, get_current_user
from app.integrations.malware_scanner import malware_scanner
from app.schemas.privacy import PrivacyCheckRequest, PrivacyCheckResponse
from app.services.orchestrator_service import orchestrator_service

router = APIRouter(prefix="/privacy", tags=["privacy"])


@router.post("/check", response_model=PrivacyCheckResponse)
async def check_privacy(
    body: PrivacyCheckRequest,
    user: AuthenticatedUser = Depends(get_current_user),
) -> PrivacyCheckResponse:
    scan_res = malware_scanner.scan_bytes(body.content.encode("utf-8", errors="ignore"))
    if scan_res.status == "infected":
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="Privacy payload quarantined: malware or suspicious script signature detected.",
        )
    return await orchestrator_service.check_privacy(user.user_id, body)
