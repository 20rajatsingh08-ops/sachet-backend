"""LangGraph-compatible node for Agent 4 (Media Authenticity) with async progress callbacks."""

from __future__ import annotations

import time
from collections.abc import Callable
from typing import Any

from app.agents.media_authenticity.detectors import MediaDetectorHook
from app.agents.media_authenticity.schemas import (
    SINGLE_MODEL_PROHIBITED_NOTE,
    MediaKind,
    MediaScanInput,
)
from app.agents.media_authenticity.service import MediaAuthenticityService
from app.agents.orchestrator.schemas import AgentFinding, OrchestratorState
from app.agents.orchestrator.tools import ExecutionGuard

ProgressCallback = Callable[[str, int, str], None]

_CODE_BY_MEDIA = {"image": "AG-04", "audio": "AG-05", "video": "AG-06"}


def _resolve_media_kind(state: OrchestratorState) -> MediaKind:
    raw = str(state.metadata.get("media_type", "")).lower()
    if raw in {"image", "video", "audio"}:
        return raw  # type: ignore[return-value]
    mime = str(state.metadata.get("mime_type", "")).lower()
    if mime.startswith("video/"):
        return "video"
    if mime.startswith("audio/"):
        return "audio"
    return "image"


async def run_media_authenticity_agent(
    state: OrchestratorState,
    *,
    service: MediaAuthenticityService | None = None,
    detector: MediaDetectorHook | None = None,
    progress_cb: ProgressCallback | None = None,
    raw_bytes: bytes | None = None,
) -> AgentFinding:
    """Support sync small-image checks and async Celery taskId progress stages."""
    guard = ExecutionGuard()
    active_service = service or MediaAuthenticityService()
    active_detector = detector or MediaDetectorHook()
    media_type = _resolve_media_kind(state)
    agent_code = _CODE_BY_MEDIA[media_type]
    start = time.monotonic()

    def _emit(stage: str, pct: int, msg: str) -> None:
        if progress_cb is not None:
            progress_cb(stage, pct, msg)

    mime_type = str(
        state.metadata.get(
            "mime_type",
            "video/mp4" if media_type == "video" else ("audio/wav" if media_type == "audio" else "image/png"),
        )
    )
    size_bytes = int(state.metadata.get("size_bytes", len(raw_bytes) if raw_bytes is not None else 0))
    storage_uri = str(state.metadata.get("storage_uri", f"ephemeral://{state.task_id}"))

    try:
        _emit("metadata", 25, f"Inspecting {media_type} container and metadata.")
        output = active_service.analyze(
            MediaScanInput(
                task_id=state.task_id,
                media_type=media_type,
                storage_uri=storage_uri,
                mime_type=mime_type,
                size_bytes=size_bytes,
                raw_bytes=raw_bytes,
            )
        )
    except Exception as exc:  # noqa: BLE001
        return guard.make_failed_finding(
            agent_code,
            exc,
            duration_ms=int((time.monotonic() - start) * 1000),
        )

    if media_type == "video":
        _emit("frame_sampling", 65, "Evaluating sampled video frames and temporal cues.")
    elif media_type == "audio":
        _emit("audio_analysis", 65, "Evaluating audio duration and spectral features.")

    det_res = active_detector.evaluate(output)
    elapsed_ms = int((time.monotonic() - start) * 1000)

    unknowns = list(output.unknowns)
    if det_res.backend == "signal_only_fallback":
        unknowns.append(det_res.note)
    limitations = list(output.limitations)
    if SINGLE_MODEL_PROHIBITED_NOTE not in limitations:
        limitations.append(SINGLE_MODEL_PROHIBITED_NOTE)
    limitations.append(f"Detector backend: {det_res.backend} ({det_res.device}).")

    _emit("complete", 100, "Media authenticity analysis complete (uncertainty preserved).")

    if output.status in {"unknown", "failed"}:
        return AgentFinding(
            agent_code=agent_code,
            status=output.status,
            duration_ms=elapsed_ms,
            risk_signal=None,
            confidence=None,
            evidence_citations=output.evidence_citations,
            unknowns=unknowns or [SINGLE_MODEL_PROHIBITED_NOTE],
            limitations=limitations,
            summary=f"{output.summary} [detector={det_res.backend}]",
        )

    combined_signal = (
        round(max(output.risk_signal or 0.0, det_res.score or 0.0), 1)
        if (output.risk_signal is not None or det_res.score is not None)
        else None
    )
    return AgentFinding(
        agent_code=agent_code,
        status="complete",
        duration_ms=elapsed_ms,
        risk_signal=combined_signal,
        confidence=output.confidence,
        evidence_citations=output.evidence_citations,
        unknowns=unknowns,
        limitations=limitations,
        summary=f"{output.summary} [detector={det_res.backend}]",
    )


class MediaAuthenticityAgent:
    """SpecialistAgentProtocol wrapper plugging Agent 4 cleanly into media_scan subgraph."""

    agent_code = "AG-04"

    def __init__(
        self,
        *,
        service: MediaAuthenticityService | None = None,
        detector: MediaDetectorHook | None = None,
        progress_cb: ProgressCallback | None = None,
        raw_bytes: bytes | None = None,
    ) -> None:
        self._service = service or MediaAuthenticityService()
        self._detector = detector or MediaDetectorHook()
        self._progress_cb = progress_cb
        self._raw_bytes = raw_bytes

    async def execute(self, state: OrchestratorState) -> AgentFinding:
        return await run_media_authenticity_agent(
            state,
            service=self._service,
            detector=self._detector,
            progress_cb=self._progress_cb,
            raw_bytes=self._raw_bytes,
        )


def as_langgraph_node(**kwargs: Any):  # type: ignore[no-untyped-def]
    """Return a LangGraph node callable expecting {'state': OrchestratorState}."""

    async def _node(payload: dict[str, Any]) -> dict[str, Any]:
        finding = await run_media_authenticity_agent(payload["state"], **kwargs)
        return {"finding": finding}

    return _node
