"""Pydantic v2 schemas for Agent 11 (Incident Response)."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field

from app.agents.orchestrator.schemas import AgentFinding, AgentStatus

IncidentType = Literal[
    "suspicious_link",
    "exposed_password",
    "sensitive_doc_leak",
    "payment_scam",
    "impersonation",
    "account_recovery",
]
IncidentSeverity = Literal["critical", "high", "medium", "low", "info"]
PlaybookPhase = Literal["containment", "recovery", "reporting"]

ZERO_AUTO_EXECUTION_NOTE = (
    "SACHET never executes automatic account changes, password resets, email deletions, "
    "or financial transactions. All playbook steps require explicit human action."
)


class IncidentInput(BaseModel):
    task_id: str = Field(default="inc_local", min_length=1, max_length=128)
    user_id: str = Field(default="user_local", min_length=1, max_length=128)
    incident_type: IncidentType
    severity: IncidentSeverity = "high"
    linked_scan_id: str | None = Field(default=None, max_length=128)
    summary: str = Field(default="", max_length=4000)
    affected_asset: str = Field(default="", max_length=256)
    risk_findings: list[AgentFinding] = Field(default_factory=list)


class PlaybookStep(BaseModel):
    step_number: int = Field(ge=1)
    phase: PlaybookPhase
    title: str = Field(min_length=2, max_length=200)
    action: str = Field(min_length=5, max_length=1000)
    priority: Literal["immediate", "high", "normal"] = "high"
    requires_human_approval: Literal[True] = True
    official_url: str | None = None
    source_date: str = "2026-Q4"


class OfficialResource(BaseModel):
    label: str
    official_url: str
    source_date: str
    verified: bool = True


class IncidentResponseOutput(BaseModel):
    agent_code: str = "AG-09"
    status: AgentStatus
    incident_id: str
    incident_type: IncidentType
    severity: IncidentSeverity
    playbook_version: str
    zero_automated_execution: Literal[True] = True
    playbook_steps: list[PlaybookStep] = Field(default_factory=list)
    official_resources: list[OfficialResource] = Field(default_factory=list)
    confidence: float | None = Field(default=None, ge=0.0, le=100.0)
    unknowns: list[str] = Field(default_factory=list)
    limitations: list[str] = Field(default_factory=lambda: [ZERO_AUTO_EXECUTION_NOTE])
    summary: str
