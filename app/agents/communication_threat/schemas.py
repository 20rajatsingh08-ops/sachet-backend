"""Pydantic v2 schemas for Agent 2 (Communication Threat Detection)."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field

from app.agents.orchestrator.schemas import AgentStatus, EvidenceItem, RiskLevel

ChannelKind = Literal["email", "sms", "chat"]
AuthOutcome = Literal["pass", "fail", "softfail", "neutral", "none", "unknown"]

AUTH_EVIDENCE_ONLY_NOTE = (
    "SPF, DKIM, and DMARC results are supporting evidence only — compromised legitimate "
    "accounts can still pass email authentication."
)
NO_E2EE_ACCESS_NOTE = (
    "Only explicitly submitted content is inspected; encrypted chats are never accessed automatically."
)


class CommunicationInput(BaseModel):
    channel: ChannelKind = "email"
    task_id: str = Field(default="comms_local", min_length=1, max_length=128)
    sender: str = Field(default="", max_length=320)
    reply_to: str | None = Field(default=None, max_length=320)
    subject: str = Field(default="", max_length=512)
    body: str = Field(default="", max_length=30_000)
    headers: dict[str, str] = Field(default_factory=dict)
    attachments_meta: list[str] = Field(default_factory=list)


class AuthSignal(BaseModel):
    spf: AuthOutcome = "unknown"
    dkim: AuthOutcome = "unknown"
    dmarc: AuthOutcome = "unknown"
    treated_as_evidence_only: Literal[True] = True
    note: str = AUTH_EVIDENCE_ONLY_NOTE


class ExtractedUrl(BaseModel):
    raw_defanged: str
    normalized_url: str
    domain: str = ""
    has_punycode: bool = False
    has_ip_literal: bool = False
    is_shortener: bool = False
    blocked_scheme: bool = False


class CueMatch(BaseModel):
    category: Literal[
        "urgency",
        "credential_lure",
        "payment_scam",
        "impersonation",
        "attachment_risk",
        "reply_to_mismatch",
    ]
    label: str
    severity: RiskLevel
    weight: float = Field(ge=0.0, le=100.0)
    snippet_redacted: str


class CommunicationFindingOutput(BaseModel):
    agent_code: str = "AG-01"
    status: AgentStatus
    channel: ChannelKind
    auth_signal: AuthSignal = Field(default_factory=AuthSignal)
    extracted_urls: list[ExtractedUrl] = Field(default_factory=list)
    cues: list[CueMatch] = Field(default_factory=list)
    masked_token_count: int = Field(default=0, ge=0)
    risk_signal: float | None = Field(default=None, ge=0.0, le=100.0)
    confidence: float | None = Field(default=None, ge=0.0, le=100.0)
    evidence_citations: list[EvidenceItem] = Field(default_factory=list)
    unknowns: list[str] = Field(default_factory=list)
    limitations: list[str] = Field(
        default_factory=lambda: [AUTH_EVIDENCE_ONLY_NOTE, NO_E2EE_ACCESS_NOTE]
    )
    summary: str
