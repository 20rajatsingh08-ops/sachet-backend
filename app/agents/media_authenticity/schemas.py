"""Pydantic v2 schemas for Agent 4 (Media Authenticity / AG-04, AG-05, AG-06)."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field

from app.agents.orchestrator.schemas import AgentStatus, EvidenceItem, RiskLevel

MediaKind = Literal["image", "video", "audio"]

SINGLE_MODEL_PROHIBITED_NOTE = (
    "No single model or heuristic can definitively declare media real or fake; "
    "corroborate high-stakes media through independent provenance checks."
)


class MediaScanInput(BaseModel):
    task_id: str = Field(default="med_local", min_length=1, max_length=128)
    media_type: MediaKind
    storage_uri: str = Field(min_length=1, max_length=512)
    mime_type: str = Field(min_length=3, max_length=120)
    size_bytes: int = Field(ge=0)
    raw_bytes: bytes | None = None
    max_duration_seconds: float = Field(default=300.0, gt=0.0, le=900.0)
    max_frames: int = Field(default=16, ge=1, le=64)


class MetadataSignals(BaseModel):
    status: Literal["ok", "stripped", "corrupt", "unknown"] = "unknown"
    format_name: str = ""
    has_exif: bool | None = None
    has_xmp: bool | None = None
    has_c2pa: bool | None = None
    codec: str | None = None
    duration_seconds: float | None = Field(default=None, ge=0.0)
    width: int | None = Field(default=None, ge=0)
    height: int | None = Field(default=None, ge=0)
    software_tag: str | None = None
    note: str = ""


class SamplingSummary(BaseModel):
    status: Literal["ok", "skipped", "unknown"] = "skipped"
    frames_sampled: int = Field(default=0, ge=0)
    max_frames_limit: int = Field(default=16, ge=1, le=64)
    audio_duration_seconds: float | None = Field(default=None, ge=0.0)
    sample_rate_hz: int | None = Field(default=None, ge=0)
    zero_crossing_rate: float | None = None
    spectral_centroid_hz: float | None = None
    note: str = ""


class SignalIndicator(BaseModel):
    category: Literal["metadata", "provenance", "frame_anomaly", "audio_spectral", "compression"]
    label: str
    severity: RiskLevel
    score: float = Field(ge=0.0, le=100.0)
    detail: str


class MediaFindingOutput(BaseModel):
    agent_code: str = "AG-04"
    status: AgentStatus
    media_type: MediaKind
    single_model_verdict_prohibited: Literal[True] = True
    metadata: MetadataSignals = Field(default_factory=MetadataSignals)
    sampling: SamplingSummary = Field(default_factory=SamplingSummary)
    indicators: list[SignalIndicator] = Field(default_factory=list)
    risk_signal: float | None = Field(default=None, ge=0.0, le=100.0)
    confidence: float | None = Field(default=None, ge=0.0, le=100.0)
    evidence_citations: list[EvidenceItem] = Field(default_factory=list)
    unknowns: list[str] = Field(default_factory=list)
    limitations: list[str] = Field(default_factory=lambda: [SINGLE_MODEL_PROHIBITED_NOTE])
    summary: str
