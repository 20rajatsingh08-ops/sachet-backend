"""Chrome Extension bridge endpoints wired to Agent 12 (ChromeProtectionService)."""

from fastapi import APIRouter, Depends, HTTPException, status

from app.agents.chrome_protection import (
    ChromeProtectionService,
    ExtensionRateLimitError,
    ExtensionSettingsPatch,
    ExtensionSettingsPayload,
    ExtensionUrlCheckRequest,
    PrivacyBoundaryError,
)
from app.core.security import AuthenticatedUser, get_extension_user
from app.schemas.extension import (
    ExtensionCheckUrlRequest,
    ExtensionCheckUrlResponse,
    ExtensionConfigResponse,
    ExtensionSettingsFlags,
    ExtensionSettingsPatchRequest,
)

router = APIRouter(prefix="/extension", tags=["extension"])
chrome_service = ChromeProtectionService()


def _to_config_response(cfg: ExtensionSettingsPayload) -> ExtensionConfigResponse:
    return ExtensionConfigResponse(
        installed=True,
        manifestVersion="V3",
        version="0.1.0",
        lastHeartbeat="Just now",
        permissions=list(cfg.granted_scopes),
        blockedToday=0,
        settings=ExtensionSettingsFlags(
            blockLookalikes=cfg.lookalike_warnings,
            warnDownloads=cfg.auto_url_check,
            localPreScreening=cfg.sync_history,
        ),
    )


@router.get("/settings", response_model=ExtensionConfigResponse)
async def get_extension_settings(
    user: AuthenticatedUser = Depends(get_extension_user),
) -> ExtensionConfigResponse:
    cfg = chrome_service.get_settings(user.user_id)
    return _to_config_response(cfg)


@router.patch("/settings", response_model=ExtensionConfigResponse)
async def patch_extension_settings(
    payload: ExtensionSettingsPatchRequest,
    user: AuthenticatedUser = Depends(get_extension_user),
) -> ExtensionConfigResponse:
    updated = chrome_service.patch_settings(
        user.user_id,
        ExtensionSettingsPatch(
            lookalike_warnings=payload.blockLookalikes,
            auto_url_check=payload.warnDownloads,
            sync_history=payload.localPreScreening,
        ),
    )
    return _to_config_response(updated)


@router.post("/check-url", response_model=ExtensionCheckUrlResponse)
async def extension_check_url(
    body: ExtensionCheckUrlRequest,
    user: AuthenticatedUser = Depends(get_extension_user),
) -> ExtensionCheckUrlResponse:
    try:
        res = chrome_service.check_url(
            user.user_id,
            ExtensionUrlCheckRequest(
                url=body.url,
                user_opt_in_history=(body.source == "navigation"),
            ),
        )
    except PrivacyBoundaryError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(exc),
        ) from exc
    except ExtensionRateLimitError as exc:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail=str(exc),
        ) from exc

    return ExtensionCheckUrlResponse(
        normalizedUrl=res.normalized_url,
        riskLevel=res.risk_level,
        confidencePercent=res.confidence,
        trustStatus="evidence-only" if res.risk_level in {"high", "critical"} else "unverified",
        verdict=res.reason,
        checkedAt=res.checked_at,
    )
