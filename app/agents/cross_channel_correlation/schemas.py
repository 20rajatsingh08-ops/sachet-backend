"""Pydantic v2 schemas for Agent 8 (Cross-Channel Correlation / AG-08)."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field

from app.agents.orchestrator.schemas import AgentStatus, EvidenceItem

NodeKind = Literal["domain", "sender", "phone", "file_hash", "scan_id"]

POSSIBLE_RELATIONSHIP_NOTE = (
    "Shared indicators represent a possible relationship only — never automatic proof of a "
    "coordinated campaign or common threat actor."
)


class CorrelationCandidate(BaseModel):
    """User-scoped historical scan input candidate used for correlation graph construction."""

    scan_id: str
    user_id: str
    channel: str = "generic"
    observed_at: str
    domains: list[str] = Field(default_factory=list)
    senders: list[str] = Field(default_factory=list)
    phones: list[str] = Field(default_factory=list)
    file_hashes: list[str] = Field(default_factory=list)


class CorrelationNode(BaseModel):
    id: str
    kind: NodeKind
    value_digest: str
    display_label: str
    channel: str = ""


class CorrelationEdge(BaseModel):
    source_id: str
    target_id: str
    relation_type: str
    evidence_count: int = Field(default=1, ge=1)
    confidence: float = Field(ge=0.0, le=90.0)
    time_window_hours: float = Field(ge=0.0)
    weight: float = Field(ge=0.0, le=1.0)


class SharedIndicatorRecord(BaseModel):
    """Structured cross-channel indicator summary with masked/hashed display."""

    type: NodeKind
    value_hash: str
    masked_preview: str
    occurrence_count: int = Field(ge=2)
    first_seen: str
    last_seen: str
    platforms: list[str] = Field(default_factory=list)


class CorrelationCluster(BaseModel):
    cluster_id: str
    scan_ids: list[str] = Field(default_factory=list)
    shared_indicators: list[str] = Field(default_factory=list)
    relationship_label: Literal["possible_relationship"] = "possible_relationship"
    max_edge_confidence: float = Field(ge=0.0, le=90.0)
    note: str = POSSIBLE_RELATIONSHIP_NOTE


class CorrelationFindingOutput(BaseModel):
    agent_code: str = "AG-08"
    status: AgentStatus
    nodes: list[CorrelationNode] = Field(default_factory=list)
    edges: list[CorrelationEdge] = Field(default_factory=list)
    clusters: list[CorrelationCluster] = Field(default_factory=list)
    matched_platforms: list[str] = Field(default_factory=list)
    shared_indicators: list[SharedIndicatorRecord] = Field(default_factory=list)
    relationship_label: Literal["possible_relationship"] = "possible_relationship"
    relationship_confidence: float | None = Field(default=None, ge=0.0, le=90.0)
    supporting_evidence: list[str] = Field(default_factory=list)
    risk_signal: float | None = Field(default=None, ge=0.0, le=100.0)
    confidence: float | None = Field(default=None, ge=0.0, le=90.0)
    evidence_citations: list[EvidenceItem] = Field(default_factory=list)
    unknowns: list[str] = Field(default_factory=list)
    limitations: list[str] = Field(default_factory=lambda: [POSSIBLE_RELATIONSHIP_NOTE])
    summary: str
