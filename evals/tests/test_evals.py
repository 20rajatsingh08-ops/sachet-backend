"""Unit & integration tests for SACHET evaluation metrics and runner."""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from evals.metrics import (
    EvalPrediction,
    compute_calibration_metrics,
    compute_classification_metrics,
    compute_latency_percentiles,
    compute_system_metrics,
)
from evals.run_evals import run_evals


def test_classification_calibration_and_latency_metrics() -> None:
    preds = [
        EvalPrediction("1", "AG-01", "url", True, True, 0.9, 10.0, True, False, 0.001, 2, 2),
        EvalPrediction("2", "AG-01", "url", False, False, 0.1, 20.0, True, False, 0.001, 2, 2),
        EvalPrediction("3", "AG-02", "sms", True, False, 0.4, 30.0, True, False, 0.002, 2, 1),
        EvalPrediction("4", "AG-02", "sms", False, True, 0.7, 40.0, False, True, 0.000, 0, 0),
    ]
    cls = compute_classification_metrics(preds)
    assert cls["tp"] == 1 and cls["fp"] == 1 and cls["tn"] == 1 and cls["fn"] == 1
    assert cls["precision"] == 0.5
    assert cls["recall"] == 0.5
    assert cls["fpr"] == 0.5
    assert cls["fnr"] == 0.5

    cal = compute_calibration_metrics(preds)
    assert 0.0 <= cal["brier_score"] <= 1.0
    assert 0.0 <= cal["ece"] <= 1.0

    lat = compute_latency_percentiles([p.latency_ms for p in preds])
    assert lat["p50_ms"] == 20.0
    assert lat["p95_ms"] == 40.0

    sys_m = compute_system_metrics(preds)
    assert sys_m["api_availability_pct"] == 75.0
    assert sys_m["agent_failure_rate_pct"] == 25.0
    assert sys_m["grounded_evidence_pct"] == 83.33


def test_run_evals_covers_all_12_agents_and_writes_reports(tmp_path: Path) -> None:
    report = run_evals(reports_dir=tmp_path)
    assert report["benchmark_status"] == "preliminary_synthetic"
    assert len(report["per_agent"]) == 12
    assert (tmp_path / "latest.md").exists()
    assert (tmp_path / "latest.json").exists()
    loaded = json.loads((tmp_path / "latest.json").read_text(encoding="utf-8"))
    assert loaded["benchmark_status"] == "preliminary_synthetic"
