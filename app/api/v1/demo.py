"""Replayable Demo & Offline Showcase endpoints (disabled in production unless enabled)."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, status

from app.core.config import Settings, get_settings
from app.services.demo_scenarios import (
    DemoReplayResult,
    DemoScenarioSummary,
    get_demo_replay,
    list_demo_scenarios,
)

router = APIRouter(prefix="/demo", tags=["demo"])


def _require_demo_enabled(settings: Settings = Depends(get_settings)) -> None:
    if settings.app_env == "production" and not settings.enable_demo_replay:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Demo replay endpoints are disabled in production.",
        )


@router.get("/scenarios", response_model=list[DemoScenarioSummary])
async def get_scenarios(
    _: None = Depends(_require_demo_enabled),
) -> list[DemoScenarioSummary]:
    return list_demo_scenarios()


@router.post("/replay/{scenario_id}", response_model=DemoReplayResult)
async def replay_scenario(
    scenario_id: str,
    _: None = Depends(_require_demo_enabled),
) -> DemoReplayResult:
    result = get_demo_replay(scenario_id)
    if result is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Demo scenario '{scenario_id}' was not found.",
        )
    return result
