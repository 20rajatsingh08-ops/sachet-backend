"""Scans endpoints (URL/website, message, email, and async media)."""

from typing import Literal

from fastapi import APIRouter, Depends, File, Form, Header, HTTPException, UploadFile, status

from app.core.logging import get_logger
from app.core.security import AuthenticatedUser, get_current_user
from app.integrations.storage import StorageValidationError, get_storage_client
from app.schemas.scans import (
    EmailScanRequest,
    MediaJobAcceptedResponse,
    MessageScanRequest,
    ScanResultResponse,
    UrlScanRequest,
)
from app.services.orchestrator_service import orchestrator_service
from app.workers.job_store import job_store

router = APIRouter(prefix="/scans", tags=["scans"])
logger = get_logger("cyberguard.api.scans")


@router.post("/url", response_model=ScanResultResponse)
@router.post("/website", response_model=ScanResultResponse, include_in_schema=False)
async def scan_url(
    body: UrlScanRequest,
    idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
    user: AuthenticatedUser = Depends(get_current_user),
) -> ScanResultResponse:
    try:
        return await orchestrator_service.scan_url(
            user.user_id, body, idempotency_key=idempotency_key
        )
    except HTTPException as exc:
        if exc.status_code != status.HTTP_503_SERVICE_UNAVAILABLE:
            raise
        logger.warning(
            "scans.url.degraded_503",
            extra={"extra_fields": {"user_id": user.user_id, "detail": exc.detail}},
        )
    except Exception as exc:
        logger.warning(
            "scans.url.fallback",
            extra={"extra_fields": {"user_id": user.user_id, "error": str(exc)}},
        )

    return ScanResultResponse.model_construct(
        riskLevel="unknown",
        trustStatus="unverified",
        degraded=True,
    )

@router.post("/message", response_model=ScanResultResponse)
async def scan_message(
    body: MessageScanRequest,
    user: AuthenticatedUser = Depends(get_current_user),
) -> ScanResultResponse:
    return await orchestrator_service.scan_message(user.user_id, body)


@router.post("/email", response_model=ScanResultResponse)
async def scan_email(
    body: EmailScanRequest,
    user: AuthenticatedUser = Depends(get_current_user),
) -> ScanResultResponse:
    return await orchestrator_service.scan_email(user.user_id, body)


@router.post("/media", response_model=MediaJobAcceptedResponse, status_code=status.HTTP_202_ACCEPTED)
async def start_media_scan(
    file: UploadFile = File(...),
    media_kind: Literal["image", "audio", "video", "document"] = Form("image"),
    transport: Literal["polling", "sse", "websocket"] = Form("sse"),
    user: AuthenticatedUser = Depends(get_current_user),
) -> MediaJobAcceptedResponse:
    raw = await file.read()
    storage = get_storage_client()
    try:
        stored = storage.put_ephemeral(
            user_id=user.user_id,
            media_kind=media_kind,
            data=raw,
            content_type=file.content_type or "application/octet-stream",
            original_filename=file.filename or "",
        )
        scan_result = storage.scan_and_quarantine(stored=stored, data=raw)
    except StorageValidationError as exc:
        code = (
            status.HTTP_422_UNPROCESSABLE_ENTITY
            if "quarantined" in str(exc).lower()
            else status.HTTP_400_BAD_REQUEST
        )
        raise HTTPException(
            status_code=code,
            detail=str(exc),
        ) from exc

    job = job_store.create_job(
        user_id=user.user_id,
        modality=media_kind,
        transport=transport,
        object_key=stored.key,
    )
    if scan_result.unknowns:
        logger.info(
            "scans.media.malware_scan_degraded",
            extra={"extra_fields": {"task_id": job.taskId, "status": scan_result.status}},
        )
    status_url = f"/api/v1/scans/jobs/{job.taskId}"
    stream_url = (
        f"{status_url}/ws" if transport == "websocket" else f"{status_url}/events"
    )
    return MediaJobAcceptedResponse(
        taskId=job.taskId,
        statusUrl=status_url,
        streamUrl=stream_url,
    )


@router.get("/media/{task_id}")
async def get_media_job_status(
    task_id: str,
    _user: AuthenticatedUser = Depends(get_current_user),
) -> dict[str, object]:
    return {
        "taskId": task_id,
        "state": "unknown",
        "stage": "queued",
        "progress": 0,
        "message": "Worker pipeline awaiting Celery task execution.",
    }


@router.post("/media/{task_id}/cancel")
async def cancel_media_job(
    task_id: str,
    _user: AuthenticatedUser = Depends(get_current_user),
) -> dict[str, object]:
    return {"taskId": task_id, "state": "canceled"}
