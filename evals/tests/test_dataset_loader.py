"""Unit tests for the offline evaluation dataset loader."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from evals.datasets.loader import (
    load_csv_dataset,
    load_dataset,
    load_json_dataset,
    load_jsonl_dataset,
)

DATASETS_DIR = Path(__file__).resolve().parent.parent / "datasets"


def test_load_sample_csv_and_jsonl_templates() -> None:
    urls = load_csv_dataset(DATASETS_DIR / "urls_sample.csv")
    comms = load_csv_dataset(DATASETS_DIR / "comms_sample.csv")
    pii = load_jsonl_dataset(DATASETS_DIR / "pii_sample.jsonl")

    assert len(urls) == 6
    assert {s.label for s in urls} == {"malicious", "benign"}
    assert len(comms) == 6
    assert comms[3].metadata["auth_results"] == "spf=pass dkim=pass dmarc=pass"
    assert len(pii) == 3
    assert "api_key" in pii[0].metadata["pii_categories"]


def test_deduplication_and_json_loading(tmp_path: Path) -> None:
    json_file = tmp_path / "dups.json"
    json_file.write_text(
        json.dumps(
            [
                {
                    "sample_id": "1",
                    "category": "url",
                    "content": "https://example.com/a",
                    "label": "benign",
                    "source_dataset": "test",
                },
                {
                    "sample_id": "2",
                    "category": "url",
                    "content": "HTTPS://EXAMPLE.COM/A",
                    "label": "benign",
                    "source_dataset": "test",
                },
            ]
        ),
        encoding="utf-8",
    )
    loaded = load_json_dataset(json_file)
    assert len(loaded) == 1


def test_rejects_remote_urls_and_oversized_files(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="outbound network calls are prohibited"):
        load_dataset("https://example.com/evil-dataset.csv")

    big = tmp_path / "big.jsonl"
    big.write_text("x" * 200, encoding="utf-8")
    with pytest.raises(ValueError, match="exceeds max_bytes limit"):
        load_jsonl_dataset(big, max_bytes=50)
