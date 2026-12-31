"""Dashboard summary schemas matching frontend validateDashboardResponse."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field


class KpiMetricSchema(BaseModel):
    id: str
    label: str
    value: str
    delta: str | None = None
    trend: Literal["up", "down", "neutral"] | None = None
    accent: Literal["cyan", "accent", "purple", "success", "warning", "danger"] = "cyan"
    hint: str | None = None
    sparkline: list[int] = Field(default_factory=list)


class SecurityAlertSchema(BaseModel):
    id: str
    title: str
    summary: str
    severity: Literal["critical", "high", "medium", "low", "info"]
    source: str
    status: Literal["open", "investigating", "resolved", "dismissed"]
    timestamp: str
    confidence: float = Field(ge=0, le=100)
    recommendedAction: str


class IntegrationSummarySchema(BaseModel):
    id: str
    name: str
    category: Literal["browser", "email", "messaging", "siem", "api"]
    state: Literal["connected", "disconnected", "pending", "error"]
    description: str
    lastSyncedAt: str | None = None
    eventsProcessed: int | None = None


class DashboardResponse(BaseModel):
    securityScore: float = Field(ge=0, le=100)
    kpis: list[KpiMetricSchema] = Field(default_factory=list)
    alerts: list[SecurityAlertSchema] = Field(default_factory=list)
    integrations: list[IntegrationSummarySchema] = Field(default_factory=list)
    telemetry: dict[str, float | int] = Field(default_factory=dict)
    generatedAt: str
