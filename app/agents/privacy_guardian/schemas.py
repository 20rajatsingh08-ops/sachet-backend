"""Pydantic v2 schemas for Agent 5 (Privacy Guardian / AG-10)."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field

from app.agents.orchestrator.schemas import AgentStatus, EvidenceItem

PRIVACY_LIMITATION_NOTE = (
    "Automated redaction reduces leakage risk but may miss novel proprietary identifiers; "
    "review sensitive documents manually before external sharing."
)


class PrivacyScanInput(BaseModel):
    task_id: str = Field(default="priv_local", min_length=1, max_length=128)
    text: str = Field(default="", max_length=50_000)
    prompt: str = Field(default="", max_length=50_000)
    document_ref: str | None = Field(default=None, max_length=256)
    ocr_enabled: bool = False
    local_only: bool = True
    ocr_file_bytes: bytes | None = None
    ocr_content_type: str = ""


class DetectedEntity(BaseModel):
    """Metadata span only — masked_preview NEVER contains raw secret characters."""

    entity_type: str
    start: int = Field(ge=0)
    end: int = Field(ge=0)
    confidence: float = Field(ge=0.0, le=1.0)
    source: Literal["regex", "entropy", "presidio", "spacy"]
    masked_preview: str


class OcrExtractionResult(BaseModel):
    status: Literal["ok", "skipped", "unknown"] = "skipped"
    extracted_text: str = ""
    note: str = ""


class RedactionResult(BaseModel):
    redacted_text: str
    entities: list[DetectedEntity] = Field(default_factory=list)
    entity_counts: dict[str, int] = Field(default_factory=dict)
    safer_prompt: str = ""
    local_only_enforced: bool = True
    ocr_status: Literal["ok", "skipped", "unknown"] = "skipped"
    recognizer_backend: str = "regex_entropy_fallback"


class PrivacyFindingOutput(BaseModel):
    agent_code: str = "AG-10"
    status: AgentStatus
    redaction: RedactionResult
    risk_signal: float | None = Field(default=None, ge=0.0, le=100.0)
    confidence: float | None = Field(default=None, ge=0.0, le=100.0)
    evidence_citations: list[EvidenceItem] = Field(default_factory=list)
    unknowns: list[str] = Field(default_factory=list)
    limitations: list[str] = Field(default_factory=lambda: [PRIVACY_LIMITATION_NOTE])
    summary: str
