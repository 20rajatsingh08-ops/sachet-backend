"""Incident response schemas matching validateIncidentsResponse."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field

IncidentStatus = Literal["open", "triaging", "contained", "resolved"]
IncidentSeverity = Literal["critical", "high", "medium", "low", "info"]


class PlaybookStepSchema(BaseModel):
    id: str
    label: str
    detail: str
    status: Literal["todo", "done", "blocked"] = "todo"


class CreateIncidentRequest(BaseModel):
    incidentType: Literal[
        "suspicious_link",
        "exposed_password",
        "sensitive_document",
        "payment_scam",
        "impersonation",
        "account_takeover",
    ] = "suspicious_link"
    severity: IncidentSeverity = "high"
    title: str = Field(min_length=2, max_length=200)
    affectedAsset: str = Field(default="", max_length=256)
    notes: str = Field(default="", max_length=4000)


class IncidentRecordSchema(BaseModel):
    id: str
    title: str
    summary: str
    severity: IncidentSeverity
    status: IncidentStatus
    source: str
    detectedAt: str
    confidencePercent: float = Field(ge=0, le=100)
    affectedAsset: str
    playbook: list[PlaybookStepSchema] = Field(default_factory=list)
    reportId: str


class IncidentsListResponse(BaseModel):
    items: list[IncidentRecordSchema] = Field(default_factory=list)
    total: int
