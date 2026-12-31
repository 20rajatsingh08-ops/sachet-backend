"""Agent 4 (Media Authenticity / AG-04, AG-05, AG-06) — Phase 1 package."""

from app.agents.media_authenticity.agent import (
    MediaAuthenticityAgent,
    ProgressCallback,
    as_langgraph_node,
    run_media_authenticity_agent,
)
from app.agents.media_authenticity.detectors import (
    DetectorResult,
    MediaDetectorHook,
    select_compute_device,
)
from app.agents.media_authenticity.schemas import (
    SINGLE_MODEL_PROHIBITED_NOTE,
    MediaFindingOutput,
    MediaKind,
    MediaScanInput,
    MetadataSignals,
    SamplingSummary,
    SignalIndicator,
)
from app.agents.media_authenticity.service import MediaAuthenticityService
from app.agents.media_authenticity.tools import (
    MAX_BYTES_BY_MEDIA,
    extract_audio_features_safe,
    inspect_metadata_safe,
    sample_video_frames_safe,
    validate_media_constraints,
)

__all__ = [
    "MAX_BYTES_BY_MEDIA",
    "SINGLE_MODEL_PROHIBITED_NOTE",
    "DetectorResult",
    "MediaAuthenticityAgent",
    "MediaAuthenticityService",
    "MediaDetectorHook",
    "MediaFindingOutput",
    "MediaKind",
    "MediaScanInput",
    "MetadataSignals",
    "ProgressCallback",
    "SamplingSummary",
    "SignalIndicator",
    "as_langgraph_node",
    "extract_audio_features_safe",
    "inspect_metadata_safe",
    "run_media_authenticity_agent",
    "sample_video_frames_safe",
    "select_compute_device",
    "validate_media_constraints",
]
