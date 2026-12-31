"""Isolated metadata inspection, deterministic frame sampling, and audio feature tools."""

from __future__ import annotations

import json
import shutil
import subprocess
import tempfile
from io import BytesIO
from pathlib import Path

from app.agents.media_authenticity.schemas import (
    MediaKind,
    MetadataSignals,
    SamplingSummary,
)
from app.integrations.storage import (
    ALLOWED_MIME_BY_KIND,
    StorageValidationError,
    validate_upload,
)

MAX_BYTES_BY_MEDIA: dict[MediaKind, int] = {
    "image": 15 * 1024 * 1024,
    "audio": 25 * 1024 * 1024,
    "video": 50 * 1024 * 1024,
}


def validate_media_constraints(
    *,
    media_type: MediaKind,
    mime_type: str,
    size_bytes: int,
    raw_bytes: bytes | None = None,
) -> str | None:
    """Validate MIME allowlist, size limits, and magic bytes; return error string or None."""
    if media_type not in MAX_BYTES_BY_MEDIA:
        return f"Unsupported media type: '{media_type}'."
    if size_bytes <= 0:
        return "Empty or zero-byte media rejected."
    max_b = MAX_BYTES_BY_MEDIA[media_type]
    if size_bytes > max_b:
        return f"Media exceeds size limit ({max_b // (1024 * 1024)} MB) for {media_type}."
    norm_mime = mime_type.split(";")[0].strip().lower()
    if norm_mime not in ALLOWED_MIME_BY_KIND[media_type]:
        return f"Disallowed MIME type '{norm_mime}' for {media_type}."

    if raw_bytes is not None:
        try:
            validate_upload(
                data=raw_bytes,
                media_kind=media_type,
                declared_content_type=norm_mime,
            )
        except StorageValidationError as exc:
            return str(exc)
    return None


def inspect_metadata_safe(
    media_type: MediaKind,
    raw_bytes: bytes | None,
    mime_type: str,
    *,
    timeout_seconds: float = 5.0,
) -> MetadataSignals:
    """Inspect image (Pillow) or audio/video (ffprobe) metadata with strict bounds."""
    if not raw_bytes:
        return MetadataSignals(status="unknown", note="No media bytes available for metadata inspection.")

    if media_type == "image":
        has_xmp = b"http://ns.adobe.com/xap/1.0/" in raw_bytes or b"<x:xmpmeta" in raw_bytes
        has_c2pa = b"c2pa" in raw_bytes.lower() or b"jumb" in raw_bytes.lower()
        try:
            from PIL import Image  # type: ignore[import-not-found]

            with Image.open(BytesIO(raw_bytes)) as img:
                exif = img.getexif() if hasattr(img, "getexif") else {}
                has_exif = bool(exif and len(exif) > 0)
                software = str(exif.get(305, "")) or None if has_exif else None
                status = "ok" if (has_exif or has_xmp or has_c2pa) else "stripped"
                return MetadataSignals(
                    status=status,  # type: ignore[arg-type]
                    format_name=str(img.format or mime_type),
                    has_exif=has_exif,
                    has_xmp=has_xmp,
                    has_c2pa=has_c2pa,
                    width=int(img.width),
                    height=int(img.height),
                    software_tag=software,
                    note="Stripped EXIF/XMP is common on social media and does not prove manipulation."
                    if status == "stripped"
                    else "Image metadata inspected via Pillow.",
                )
        except Exception as exc:  # noqa: BLE001
            # Header-only fallback without Pillow.
            has_exif_marker = b"Exif\x00\x00" in raw_bytes[:1024]
            status = "ok" if (has_exif_marker or has_xmp or has_c2pa) else "stripped"
            return MetadataSignals(
                status=status,  # type: ignore[arg-type]
                format_name=mime_type,
                has_exif=has_exif_marker,
                has_xmp=has_xmp,
                has_c2pa=has_c2pa,
                note=f"Pillow unavailable ({type(exc).__name__}); binary header hints checked only.",
            )

    # Audio / Video via ffprobe (shell=False, strict timeout).
    ffprobe_bin = shutil.which("ffprobe")
    if not ffprobe_bin:
        return MetadataSignals(
            status="unknown",
            format_name=mime_type,
            note="ffprobe binary not installed; container metadata unverified.",
        )

    suffix = ".mp4" if media_type == "video" else ".mp3"
    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(delete=False, suffix=suffix) as tmp:
            tmp.write(raw_bytes)
            tmp_path = Path(tmp.name)

        proc = subprocess.run(  # noqa: S603
            [
                ffprobe_bin,
                "-v",
                "quiet",
                "-print_format",
                "json",
                "-show_format",
                "-show_streams",
                str(tmp_path),
            ],
            capture_output=True,
            text=True,
            timeout=timeout_seconds,
            check=False,
        )
        if proc.returncode != 0 or not proc.stdout.strip():
            return MetadataSignals(status="corrupt", format_name=mime_type, note="ffprobe could not parse container.")
        data = json.loads(proc.stdout)
        fmt = data.get("format") or {}
        streams = data.get("streams") or []
        first_stream = streams[0] if streams else {}
        duration = float(fmt["duration"]) if "duration" in fmt else None
        return MetadataSignals(
            status="ok",
            format_name=str(fmt.get("format_name") or mime_type),
            codec=str(first_stream.get("codec_name") or "") or None,
            duration_seconds=duration,
            width=int(first_stream["width"]) if first_stream.get("width") else None,
            height=int(first_stream["height"]) if first_stream.get("height") else None,
            note="Container metadata inspected via ffprobe.",
        )
    except subprocess.TimeoutExpired:
        return MetadataSignals(status="unknown", format_name=mime_type, note="ffprobe timed out.")
    except Exception as exc:  # noqa: BLE001
        return MetadataSignals(
            status="unknown",
            format_name=mime_type,
            note=f"Container inspection failed ({type(exc).__name__}).",
        )
    finally:
        if tmp_path is not None and tmp_path.exists():
            tmp_path.unlink(missing_ok=True)


def sample_video_frames_safe(
    raw_bytes: bytes | None,
    *,
    max_frames: int = 16,
) -> SamplingSummary:
    """Deterministic evenly-spaced frame sampling via OpenCV with strict frame cap."""
    capped = max(1, min(int(max_frames), 64))
    if not raw_bytes:
        return SamplingSummary(status="unknown", max_frames_limit=capped, note="No video bytes supplied.")

    try:
        import cv2  # type: ignore[import-not-found]
    except ImportError:
        return SamplingSummary(
            status="unknown",
            max_frames_limit=capped,
            note="OpenCV not installed; frame sampling unavailable.",
        )

    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(delete=False, suffix=".mp4") as tmp:
            tmp.write(raw_bytes)
            tmp_path = Path(tmp.name)

        cap = cv2.VideoCapture(str(tmp_path))
        if not cap.isOpened():
            return SamplingSummary(status="unknown", max_frames_limit=capped, note="Video could not be opened.")
        total = int(cap.get(cv2.CAP_PROP_FRAME_COUNT) or 0)
        if total <= 0:
            cap.release()
            return SamplingSummary(status="unknown", max_frames_limit=capped, note="Video reported zero frames.")

        step = max(1, total // capped)
        sampled = 0
        for idx in range(0, total, step):
            if sampled >= capped:
                break
            cap.set(cv2.CAP_PROP_POS_FRAMES, idx)
            ok, _frame = cap.read()
            if ok:
                sampled += 1
        cap.release()
        return SamplingSummary(
            status="ok" if sampled > 0 else "unknown",
            frames_sampled=sampled,
            max_frames_limit=capped,
            note=f"Sampled {sampled} frame(s) deterministically (limit={capped}).",
        )
    except Exception as exc:  # noqa: BLE001
        return SamplingSummary(
            status="unknown",
            max_frames_limit=capped,
            note=f"Frame sampling failed ({type(exc).__name__}).",
        )
    finally:
        if tmp_path is not None and tmp_path.exists():
            tmp_path.unlink(missing_ok=True)


def extract_audio_features_safe(
    raw_bytes: bytes | None,
    *,
    max_duration_seconds: float = 300.0,
) -> SamplingSummary:
    """Deterministic spectral/duration audio feature check via librosa with duration cap."""
    if not raw_bytes:
        return SamplingSummary(status="unknown", note="No audio bytes supplied.")

    try:
        import librosa  # type: ignore[import-not-found]
        import numpy as np  # type: ignore[import-not-found]
    except ImportError:
        return SamplingSummary(
            status="unknown",
            note="librosa not installed; spectral audio feature extraction unavailable.",
        )

    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(delete=False, suffix=".wav") as tmp:
            tmp.write(raw_bytes)
            tmp_path = Path(tmp.name)

        y, sr = librosa.load(str(tmp_path), sr=None, duration=max_duration_seconds)
        duration = round(float(len(y) / sr), 2) if sr else 0.0
        zcr = round(float(np.mean(librosa.feature.zero_crossing_rate(y))), 4) if len(y) else 0.0
        centroid = round(float(np.mean(librosa.feature.spectral_centroid(y=y, sr=sr))), 2) if len(y) else 0.0
        return SamplingSummary(
            status="ok",
            audio_duration_seconds=duration,
            sample_rate_hz=int(sr),
            zero_crossing_rate=zcr,
            spectral_centroid_hz=centroid,
            note="Audio features extracted within duration bound.",
        )
    except Exception as exc:  # noqa: BLE001
        return SamplingSummary(
            status="unknown",
            note=f"Audio feature extraction failed ({type(exc).__name__}).",
        )
    finally:
        if tmp_path is not None and tmp_path.exists():
            tmp_path.unlink(missing_ok=True)
