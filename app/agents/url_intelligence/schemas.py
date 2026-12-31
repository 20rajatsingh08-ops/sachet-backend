"""Pydantic v2 schemas for Agent 1 (URL & Website Intelligence)."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field

from app.agents.orchestrator.schemas import AgentStatus, EvidenceItem

HTTPS_SAFETY_NOTE = (
    "HTTPS / valid TLS only indicates encrypted transport and never proves a website is trustworthy."
)


class UrlScanInput(BaseModel):
    url: str = Field(min_length=1, max_length=2048)
    task_id: str = Field(default="url_local", min_length=1, max_length=128)
    max_redirects: int = Field(default=5, ge=0, le=10)
    timeout_seconds: float = Field(default=5.0, gt=0.1, le=20.0)
    include_dns: bool = True
    include_rdap: bool = True
    fetch_page_preview: bool = True


class RedirectHop(BaseModel):
    step: int = Field(ge=1)
    url: str
    status_code: int
    location_host: str = ""
    is_cross_domain: bool = False


class DnsRecordSummary(BaseModel):
    status: Literal["ok", "partial", "unknown"] = "unknown"
    a_records: list[str] = Field(default_factory=list)
    aaaa_records: list[str] = Field(default_factory=list)
    ns_records: list[str] = Field(default_factory=list)
    mx_records: list[str] = Field(default_factory=list)
    txt_records: list[str] = Field(default_factory=list)
    note: str = ""


class RdapSummary(BaseModel):
    status: Literal["ok", "unknown"] = "unknown"
    domain: str = ""
    registrar: str | None = None
    created_at: str | None = None
    expires_at: str | None = None
    domain_age_days: int | None = Field(default=None, ge=0)
    status_flags: list[str] = Field(default_factory=list)
    note: str = ""


class UrlBehaviorIndicators(BaseModel):
    uses_https: bool = False
    has_punycode: bool = False
    has_mixed_script: bool = False
    has_ip_literal: bool = False
    has_suspicious_tld: bool = False
    has_at_symbol: bool = False
    subdomain_depth: int = Field(default=0, ge=0)
    query_secrets_redacted: int = Field(default=0, ge=0)
    form_actions: list[str] = Field(default_factory=list)
    external_script_hosts: list[str] = Field(default_factory=list)
    has_password_input: bool = False
    tls_issuer: str | None = None
    tls_days_valid: int | None = None
    https_safety_note: str = HTTPS_SAFETY_NOTE


class UrlFindingOutput(BaseModel):
    agent_code: str = "AG-02"
    status: AgentStatus
    normalized_url: str
    registered_domain: str = ""
    risk_signal: float | None = Field(default=None, ge=0, le=100)
    confidence: float | None = Field(default=None, ge=0, le=100)
    evidence_citations: list[EvidenceItem] = Field(default_factory=list)
    unknowns: list[str] = Field(default_factory=list)
    limitations: list[str] = Field(default_factory=lambda: [HTTPS_SAFETY_NOTE])
    redirect_chain: list[RedirectHop] = Field(default_factory=list)
    dns: DnsRecordSummary = Field(default_factory=DnsRecordSummary)
    rdap: RdapSummary = Field(default_factory=RdapSummary)
    behavior: UrlBehaviorIndicators = Field(default_factory=UrlBehaviorIndicators)
    summary: str
