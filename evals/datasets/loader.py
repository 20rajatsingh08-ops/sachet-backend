"""Offline-only sanitized dataset ingestion layer for SACHET evaluations."""

from __future__ import annotations

import csv
import json
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, Field

from app.core.logging import get_logger, scrub_text

logger = get_logger("cyberguard.evals.loader")

MAX_DATASET_BYTES = 25 * 1024 * 1024  # 25 MB safety cap

EvalCategory = Literal["url", "sms", "email", "pii", "media"]
EvalLabel = Literal["malicious", "benign", "ambiguous", "pii_present", "no_pii"]


class EvalSample(BaseModel):
    """Standardized evaluation sample across URL, Comms, PII, and Media datasets."""

    sample_id: str = Field(min_length=1, max_length=128)
    category: EvalCategory
    content: str = Field(min_length=1, max_length=50_000)
    label: EvalLabel
    source_dataset: str = Field(min_length=1, max_length=128)
    metadata: dict[str, Any] = Field(default_factory=dict)


def assert_offline_path(path_or_ref: str | Path) -> Path:
    """Reject remote URLs so dataset loading never makes outbound HTTP calls."""
    raw = str(path_or_ref).strip()
    lower = raw.lower()
    if lower.startswith(("http://", "https://", "ftp://", "s3://")):
        raise ValueError(
            "Offline dataset loader only accepts local file paths; outbound network calls are prohibited."
        )
    path = Path(raw)
    if not path.exists() or not path.is_file():
        raise FileNotFoundError(f"Dataset file not found: {path}")
    return path


def _check_file_size(path: Path, max_bytes: int) -> None:
    size = path.stat().st_size
    if size > max_bytes:
        raise ValueError(
            f"Dataset file {path.name} ({size} bytes) exceeds max_bytes limit ({max_bytes})."
        )


def _deduplicate_samples(samples: list[EvalSample]) -> list[EvalSample]:
    seen: set[tuple[str, str]] = set()
    unique: list[EvalSample] = []
    for sample in samples:
        key = (sample.category, sample.content.strip().lower())
        if key not in seen:
            seen.add(key)
            unique.append(sample)
    return unique


def _parse_metadata(raw_meta: Any) -> dict[str, Any]:
    if isinstance(raw_meta, dict):
        return dict(raw_meta)
    if isinstance(raw_meta, str) and raw_meta.strip():
        try:
            parsed = json.loads(raw_meta)
            return parsed if isinstance(parsed, dict) else {"raw_metadata": raw_meta}
        except json.JSONDecodeError:
            return {"raw_metadata": raw_meta}
    return {}


def load_csv_dataset(
    path_or_ref: str | Path,
    *,
    max_bytes: int = MAX_DATASET_BYTES,
) -> list[EvalSample]:
    """Load and deduplicate EvalSample rows from a local CSV file."""
    path = assert_offline_path(path_or_ref)
    _check_file_size(path, max_bytes)

    samples: list[EvalSample] = []
    with path.open("r", encoding="utf-8", newline="") as handle:
        reader = csv.DictReader(handle)
        for idx, row in enumerate(reader, start=1):
            content = str(row.get("content") or "").strip()
            if not content:
                continue
            meta = _parse_metadata(row.get("metadata"))
            for extra_col in ("sender_hint", "headers", "auth_results"):
                val = str(row.get(extra_col) or "").strip()
                if val:
                    meta[extra_col] = val

            samples.append(
                EvalSample(
                    sample_id=str(row.get("sample_id") or f"{path.stem}_{idx}"),
                    category=str(row.get("category") or "url").strip().lower(),  # type: ignore[arg-type]
                    content=content,
                    label=str(row.get("label") or "ambiguous").strip().lower(),  # type: ignore[arg-type]
                    source_dataset=str(row.get("source_dataset") or path.stem).strip(),
                    metadata=meta,
                )
            )

    deduped = _deduplicate_samples(samples)
    logger.info(
        "evals.dataset.loaded_csv",
        extra={
            "extra_fields": {
                "file": scrub_text(path.name),
                "raw_count": len(samples),
                "deduped_count": len(deduped),
            }
        },
    )
    return deduped


def load_jsonl_dataset(
    path_or_ref: str | Path,
    *,
    max_bytes: int = MAX_DATASET_BYTES,
) -> list[EvalSample]:
    """Load and deduplicate EvalSample rows from a local JSONL file."""
    path = assert_offline_path(path_or_ref)
    _check_file_size(path, max_bytes)

    samples: list[EvalSample] = []
    with path.open("r", encoding="utf-8") as handle:
        for idx, line in enumerate(handle, start=1):
            stripped = line.strip()
            if not stripped:
                continue
            obj = json.loads(stripped)
            if not isinstance(obj, dict):
                continue
            samples.append(
                EvalSample(
                    sample_id=str(obj.get("sample_id") or f"{path.stem}_{idx}"),
                    category=obj["category"],
                    content=str(obj["content"]),
                    label=obj["label"],
                    source_dataset=str(obj.get("source_dataset") or path.stem),
                    metadata=_parse_metadata(obj.get("metadata")),
                )
            )

    deduped = _deduplicate_samples(samples)
    logger.info(
        "evals.dataset.loaded_jsonl",
        extra={
            "extra_fields": {
                "file": scrub_text(path.name),
                "raw_count": len(samples),
                "deduped_count": len(deduped),
            }
        },
    )
    return deduped


def load_json_dataset(
    path_or_ref: str | Path,
    *,
    max_bytes: int = MAX_DATASET_BYTES,
) -> list[EvalSample]:
    """Load and deduplicate EvalSample rows from a local JSON array file."""
    path = assert_offline_path(path_or_ref)
    _check_file_size(path, max_bytes)

    raw = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(raw, list):
        raise ValueError("JSON dataset must be a list of EvalSample objects.")

    samples = [EvalSample.model_validate(item) for item in raw]
    deduped = _deduplicate_samples(samples)
    logger.info(
        "evals.dataset.loaded_json",
        extra={
            "extra_fields": {
                "file": scrub_text(path.name),
                "raw_count": len(samples),
                "deduped_count": len(deduped),
            }
        },
    )
    return deduped


def load_dataset(
    path_or_ref: str | Path,
    *,
    max_bytes: int = MAX_DATASET_BYTES,
) -> list[EvalSample]:
    """Auto-detect local CSV, JSONL, or JSON dataset and return deduplicated EvalSample list."""
    path = assert_offline_path(path_or_ref)
    suffix = path.suffix.lower()
    if suffix == ".csv":
        return load_csv_dataset(path, max_bytes=max_bytes)
    if suffix == ".jsonl":
        return load_jsonl_dataset(path, max_bytes=max_bytes)
    if suffix == ".json":
        return load_json_dataset(path, max_bytes=max_bytes)
    raise ValueError(f"Unsupported dataset format: {suffix}")
