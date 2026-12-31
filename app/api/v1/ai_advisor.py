"""AI Advisor endpoints (analyze & compare)."""

from fastapi import APIRouter, Depends

from app.core.security import AuthenticatedUser, get_current_user
from app.schemas.ai_advisor import (
    AiAdvisorAnalyzeRequest,
    AiAdvisorAnalyzeResponse,
    AiAdvisorCompareRequest,
    AiAdvisorCompareResponse,
)
from app.services.scan_service import ScanService

router = APIRouter(prefix="/ai-advisor", tags=["ai-advisor"])
scan_service = ScanService()


@router.post("/analyze", response_model=AiAdvisorAnalyzeResponse)
async def analyze_prompt(
    body: AiAdvisorAnalyzeRequest,
    _user: AuthenticatedUser = Depends(get_current_user),
) -> AiAdvisorAnalyzeResponse:
    return scan_service.analyze_ai_prompt(body)


@router.post("/compare", response_model=AiAdvisorCompareResponse)
async def compare_platforms_post(
    body: AiAdvisorCompareRequest,
) -> AiAdvisorCompareResponse:
    return scan_service.compare_ai_platforms(body)


@router.get("/compare", response_model=AiAdvisorCompareResponse)
async def compare_platforms_get() -> AiAdvisorCompareResponse:
    return scan_service.compare_ai_platforms(AiAdvisorCompareRequest())
