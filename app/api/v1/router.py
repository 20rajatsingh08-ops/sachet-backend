"""Aggregated /api/v1 router."""

from fastapi import APIRouter

from app.api.v1 import (
    ai_advisor,
    auth,
    dashboard,
    demo,
    extension,
    incidents,
    privacy,
    recommendations,
    scans,
    streams,
)
from app.api.v1.endpoints import (
    integrations_connectors,
    integrations_part2,
    integrations_part3,
)
from app.api.v1.resources import history_router, reports_router, threat_intel_router

api_v1_router = APIRouter()
api_v1_router.include_router(auth.router)
api_v1_router.include_router(dashboard.router)
api_v1_router.include_router(scans.router)
api_v1_router.include_router(streams.router)
api_v1_router.include_router(privacy.router)
api_v1_router.include_router(ai_advisor.router)
api_v1_router.include_router(recommendations.router)
api_v1_router.include_router(incidents.router)
api_v1_router.include_router(reports_router)
api_v1_router.include_router(history_router)
api_v1_router.include_router(threat_intel_router)
api_v1_router.include_router(extension.router)
api_v1_router.include_router(demo.router)
api_v1_router.include_router(integrations_connectors.router)
api_v1_router.include_router(integrations_part2.router)
api_v1_router.include_router(integrations_part3.router)
