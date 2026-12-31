"""Service layer for Agent 4 (Media Authenticity) enforcing multi-signal uncertainty."""

from __future__ import annotations

from app.agents.media_authenticity.schemas import (
    SINGLE_MODEL_PROHIBITED_NOTE,
    MediaFindingOutput,
    MediaScanInput,
    SamplingSummary,
    SignalIndicator,
)
from app.agents.media_authenticity.tools import (
    extract_audio_features_safe,
    inspect_metadata_safe,
    sample_video_frames_safe,
    validate_media_constraints,
)
from app.agents.orchestrator.schemas import EvidenceItem
from app.core.logging import get_logger

logger = get_logger("cyberguard.media_authenticity.service")

_CODE_BY_MEDIA = {"image": "AG-04", "audio": "AG-05", "video": "AG-06"}


class MediaAuthenticityService:
    """Aggregates metadata/sampling cues without ever issuing a single-model real/fake verdict."""

    def analyze(self, inp: MediaScanInput) -> MediaFindingOutput:
        agent_code = _CODE_BY_MEDIA[inp.media_type]
        validation_err = validate_media_constraints(
            media_type=inp.media_type,
            mime_type=inp.mime_type,
            size_bytes=inp.size_bytes,
            raw_bytes=inp.raw_bytes,
        )
        if validation_err is not None:
            return MediaFindingOutput(
                agent_code=agent_code,
                status="unknown",
                media_type=inp.media_type,
                single_model_verdict_prohibited=True,
                risk_signal=None,
                confidence=None,
                unknowns=[f"Media rejected before inspection: {validation_err}"],
                limitations=[SINGLE_MODEL_PROHIBITED_NOTE],
                summary=f"Media validation rejected input ({validation_err}).",
            )

        logger.info(
            "media_auth.analyze.start",
            extra={
                "extra_fields": {
                    "task_id": inp.task_id,
                    "media_type": inp.media_type,
                    "size_bytes": inp.size_bytes,
                }
            },
        )

        metadata = inspect_metadata_safe(inp.media_type, inp.raw_bytes, inp.mime_type)
        if inp.media_type == "video":
            sampling = sample_video_frames_safe(inp.raw_bytes, max_frames=inp.max_frames)
        elif inp.media_type == "audio":
            sampling = extract_audio_features_safe(
                inp.raw_bytes,
                max_duration_seconds=inp.max_duration_seconds,
            )
        else:
            sampling = SamplingSummary(status="skipped", max_frames_limit=inp.max_frames)

        indicators: list[SignalIndicator] = []
        evidence: list[EvidenceItem] = []
        unknowns: list[str] = []

        if metadata.status == "corrupt":
            unknowns.append(metadata.note or "Container reported corrupt or truncated.")
        elif metadata.status == "unknown":
            unknowns.append(metadata.note or "Metadata inspection unavailable.")
        elif metadata.status == "stripped":
            indicators.append(
                SignalIndicator(
                    category="compression",
                    label="Metadata stripped / absent",
                    severity="low",
                    score=18.0,
                    detail=metadata.note or "EXIF/XMP/C2PA tags absent (common after messaging compression).",
                )
            )
            unknowns.append("Stripped metadata prevents camera/provenance verification.")

        if metadata.has_c2pa:
            indicators.append(
                SignalIndicator(
                    category="provenance",
                    label="C2PA provenance marker present",
                    severity="low",
                    score=5.0,
                    detail="Container bytes include a C2PA marker (cryptographic chain still requires validation).",
                )
            )

        if sampling.status == "unknown":
            unknowns.append(sampling.note or "Sampling backend unavailable.")

        for idx, ind in enumerate(indicators, start=1):
            evidence.append(
                EvidenceItem(
                    id=f"ev-{inp.task_id}-med-{idx}",
                    label=ind.label,
                    detail=ind.detail,
                    severity=ind.severity,
                    source=agent_code,
                    reliability="C",
                )
            )

        # Always keep media output uncertainty-calibrated; never emit definitive real/fake verdicts.
        has_full_signals = metadata.status == "ok" and sampling.status in {"ok", "skipped"}
        if has_full_signals:
            risk_signal: float | None = round(max((i.score for i in indicators), default=15.0), 1)
            confidence: float | None = 62.0
            status = "complete"
        else:
            risk_signal = None
            confidence = None
            status = "unknown"
            unknowns.append(SINGLE_MODEL_PROHIBITED_NOTE)

        return MediaFindingOutput(
            agent_code=agent_code,
            status=status,
            media_type=inp.media_type,
            single_model_verdict_prohibited=True,
            metadata=metadata,
            sampling=sampling,
            indicators=indicators,
            risk_signal=risk_signal,
            confidence=confidence,
            evidence_citations=evidence,
            unknowns=unknowns,
            limitations=[SINGLE_MODEL_PROHIBITED_NOTE],
            summary=(
                f"Multi-signal {inp.media_type} inspection finished with status='{status}' "
                "(no single-model authenticity verdict)."
            ),
        )
