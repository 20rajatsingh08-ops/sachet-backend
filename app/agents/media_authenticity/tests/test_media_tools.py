"""Unit tests for Agent 4 (Media Authenticity) validation, metadata, sampling bounds, and uncertainty."""

from __future__ import annotations

import re
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[4]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

HEX_COLOR_RE = re.compile(r"#[0-9a-fA-F]{3,8}\b")
PNG_HEADER = b"\x89PNG\r\n\x1a\n" + b"\x00" * 32


def test_corrupt_oversized_and_disallowed_media_rejected() -> None:
    pytest.importorskip("pydantic")
    from app.agents.media_authenticity import (
        SINGLE_MODEL_PROHIBITED_NOTE,
        MediaAuthenticityService,
        MediaScanInput,
    )

    svc = MediaAuthenticityService()

    # Zero-byte upload.
    zero = svc.analyze(
        MediaScanInput(media_type="image", storage_uri="s3://b/u/0.png", mime_type="image/png", size_bytes=0)
    )
    assert zero.status == "unknown"
    assert zero.risk_signal is None
    assert zero.single_model_verdict_prohibited is True

    # Oversized image (>15 MB).
    big = svc.analyze(
        MediaScanInput(
            media_type="image",
            storage_uri="s3://b/u/big.png",
            mime_type="image/png",
            size_bytes=16 * 1024 * 1024,
        )
    )
    assert big.status == "unknown"
    assert "size limit" in big.unknowns[0].lower()

    # Corrupt executable masquerading as PNG.
    spoof = svc.analyze(
        MediaScanInput(
            media_type="image",
            storage_uri="s3://b/u/evil.png",
            mime_type="image/png",
            size_bytes=12,
            raw_bytes=b"MZ\x90\x00not-a-png",
        )
    )
    assert spoof.status == "unknown"
    assert SINGLE_MODEL_PROHIBITED_NOTE in spoof.limitations


def test_metadata_c2pa_stripped_and_sampling_bounds() -> None:
    pytest.importorskip("pydantic")
    from app.agents.media_authenticity import (
        MediaAuthenticityService,
        MediaScanInput,
        extract_audio_features_safe,
        sample_video_frames_safe,
    )

    svc = MediaAuthenticityService()

    # Stripped metadata image -> explicit uncertainty (unknown).
    stripped = svc.analyze(
        MediaScanInput(
            media_type="image",
            storage_uri="s3://b/u/stripped.png",
            mime_type="image/png",
            size_bytes=len(PNG_HEADER),
            raw_bytes=PNG_HEADER,
        )
    )
    assert stripped.agent_code == "AG-04"
    assert stripped.metadata.status == "stripped"
    assert stripped.status == "unknown"
    assert stripped.single_model_verdict_prohibited is True
    assert any("stripped" in u.lower() for u in stripped.unknowns)

    # C2PA marker detected in image bytes.
    c2pa_bytes = PNG_HEADER + b"jumb c2pa manifest"
    with_c2pa = svc.analyze(
        MediaScanInput(
            media_type="image",
            storage_uri="s3://b/u/c2pa.png",
            mime_type="image/png",
            size_bytes=len(c2pa_bytes),
            raw_bytes=c2pa_bytes,
        )
    )
    assert with_c2pa.metadata.has_c2pa is True
    assert any(ind.category == "provenance" for ind in with_c2pa.indicators)

    # Sampling helpers handle missing OpenCV/librosa gracefully and clamp frame limit.
    v_samp = sample_video_frames_safe(b"", max_frames=999)
    assert v_samp.status == "unknown"
    assert v_samp.max_frames_limit == 64

    a_samp = extract_audio_features_safe(b"")
    assert a_samp.status == "unknown"

    # Zero hardcoded hex colors in package.
    pkg_dir = ROOT / "app/agents/media_authenticity"
    for py_file in pkg_dir.glob("*.py"):
        assert HEX_COLOR_RE.search(py_file.read_text(encoding="utf-8")) is None
