"""End-to-end tests for Agent 4 (Media Authenticity) progress stages, fallbacks, and disclaimers."""

from __future__ import annotations

import asyncio
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[4]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

PNG_BYTES = b"\x89PNG\r\n\x1a\n" + b"\x00" * 32


def test_video_and_audio_progress_stages_and_missing_checkpoint_fallback() -> None:
    pytest.importorskip("pydantic")
    from app.agents.media_authenticity import (
        SINGLE_MODEL_PROHIBITED_NOTE,
        MediaDetectorHook,
        run_media_authenticity_agent,
    )
    from app.agents.orchestrator.schemas import OrchestratorState

    detector = MediaDetectorHook(checkpoint_path="/nonexistent/deepfake.pt")
    video_stages: list[tuple[str, int]] = []
    v_state = OrchestratorState(
        task_id="med-vid-1",
        user_id="alice",
        modality="media",
        sanitized_payload="clip.mp4",
        metadata={"media_type": "video", "mime_type": "video/mp4", "size_bytes": 1024},
    )
    v_finding = asyncio.run(
        run_media_authenticity_agent(
            v_state,
            detector=detector,
            progress_cb=lambda st, pct, _msg: video_stages.append((st, pct)),
        )
    )
    assert v_finding.agent_code == "AG-06"
    assert [s for s, _ in video_stages] == ["metadata", "frame_sampling", "complete"]
    assert video_stages[-1][1] == 100
    assert detector.backend == "signal_only_fallback"
    assert SINGLE_MODEL_PROHIBITED_NOTE in v_finding.limitations

    audio_stages: list[tuple[str, int]] = []
    a_state = OrchestratorState(
        task_id="med-aud-1",
        user_id="alice",
        modality="media",
        sanitized_payload="voice.wav",
        metadata={"media_type": "audio", "mime_type": "audio/wav", "size_bytes": 2048},
    )
    a_finding = asyncio.run(
        run_media_authenticity_agent(
            a_state,
            detector=detector,
            progress_cb=lambda st, pct, _msg: audio_stages.append((st, pct)),
        )
    )
    assert a_finding.agent_code == "AG-05"
    assert [s for s, _ in audio_stages] == ["metadata", "audio_analysis", "complete"]
    assert SINGLE_MODEL_PROHIBITED_NOTE in a_finding.limitations


def test_manipulated_image_fixture_and_media_subgraph_integration() -> None:
    pytest.importorskip("pydantic")
    from app.agents.media_authenticity import (
        SINGLE_MODEL_PROHIBITED_NOTE,
        MediaAuthenticityAgent,
        MediaFindingOutput,
        MetadataSignals,
        SignalIndicator,
    )
    from app.agents.orchestrator.schemas import OrchestratorState
    from app.workflows.media_scan import MEDIA_UNCERTAINTY_LIMITATION, run_media_scan_workflow

    class ManipulatedStubService:
        def analyze(self, inp):  # type: ignore[no-untyped-def]
            _ = inp
            return MediaFindingOutput(
                agent_code="AG-04",
                status="complete",
                media_type="image",
                metadata=MetadataSignals(status="ok", has_exif=True, software_tag="SyntheticEditor"),
                indicators=[
                    SignalIndicator(
                        category="frame_anomaly",
                        label="Resampling grid mismatch",
                        severity="high",
                        score=74.0,
                        detail="Double-compression noise variance across regions.",
                    )
                ],
                risk_signal=74.0,
                confidence=62.0,
                limitations=[SINGLE_MODEL_PROHIBITED_NOTE],
                summary="Anomaly cues detected (no single-model verdict).",
            )

    state = OrchestratorState(
        task_id="med-wf-1",
        user_id="alice",
        modality="media",
        sanitized_payload="photo.png",
        metadata={"media_type": "image", "mime_type": "image/png", "size_bytes": len(PNG_BYTES)},
    )
    report, updated = asyncio.run(
        run_media_scan_workflow(
            state,
            agents={
                "agent_4_media_authenticity": MediaAuthenticityAgent(
                    service=ManipulatedStubService(),  # type: ignore[arg-type]
                    raw_bytes=PNG_BYTES,
                )
            },
        )
    )
    assert updated.agent_statuses["AG-04"] == "complete"
    assert report.risk_summary.risk_level in {"high", "critical"}
    assert SINGLE_MODEL_PROHIBITED_NOTE in report.limitations
    assert MEDIA_UNCERTAINTY_LIMITATION in report.limitations
