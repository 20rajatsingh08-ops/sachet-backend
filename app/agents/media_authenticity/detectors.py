"""Lazy-loaded PyTorch / Hugging Face detector hook with CPU/GPU selection & signal fallback."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any

from app.agents.media_authenticity.schemas import MediaFindingOutput


@dataclass(frozen=True)
class DetectorResult:
    score: float | None
    backend: str
    device: str
    is_calibrated: bool
    note: str


def select_compute_device() -> str:
    """Safely select CUDA GPU when PyTorch + CUDA are available, otherwise CPU."""
    try:
        import torch  # type: ignore[import-not-found]

        return "cuda" if torch.cuda.is_available() else "cpu"
    except ImportError:
        return "cpu_fallback"


def _signal_only_score(output: MediaFindingOutput) -> float | None:
    if not output.indicators:
        return None
    peak = max(ind.score for ind in output.indicators)
    return round(min(90.0, max(0.0, peak)), 1)


class MediaDetectorHook:
    """Optional PyTorch/HF deepfake detector with deterministic signal-only fallback."""

    def __init__(self, checkpoint_path: str | Path | None = None) -> None:
        self._checkpoint_path = Path(checkpoint_path) if checkpoint_path else None
        self._device = select_compute_device()
        self._model: Any = None
        self._backend = "signal_only_fallback"
        self._loaded = False

    @property
    def backend(self) -> str:
        return self._backend

    @property
    def device(self) -> str:
        return self._device

    def _ensure_loaded(self) -> None:
        if self._loaded:
            return
        self._loaded = True
        if self._checkpoint_path is None or not self._checkpoint_path.exists():
            self._backend = "signal_only_fallback"
            return

        # Support local PyTorch checkpoint or HF model directory lazily.
        try:
            import torch  # type: ignore[import-not-found]

            self._model = torch.load(str(self._checkpoint_path), map_location=self._device)
            self._backend = "pytorch_checkpoint"
        except Exception:  # noqa: BLE001
            self._model = None
            self._backend = "signal_only_fallback"

    def evaluate(self, output: MediaFindingOutput) -> DetectorResult:
        self._ensure_loaded()
        if self._model is not None and callable(self._model):
            try:
                raw_score = float(self._model(output))
                pct = raw_score * 100.0 if 0.0 <= raw_score <= 1.0 else raw_score
                return DetectorResult(
                    score=round(min(95.0, max(0.0, pct)), 1),
                    backend=self._backend,
                    device=self._device,
                    is_calibrated=False,
                    note="Checkpoint inference executed (still requires multi-signal corroboration).",
                )
            except Exception:  # noqa: BLE001
                pass

        return DetectorResult(
            score=_signal_only_score(output),
            backend="signal_only_fallback",
            device=self._device,
            is_calibrated=False,
            note="No trained checkpoint loaded; using deterministic metadata/sampling cues only.",
        )
