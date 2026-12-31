"""Unit tests for evals/calibrate_weights.py."""

from __future__ import annotations

from pathlib import Path

from evals.calibrate_weights import (
    BASELINE_WEIGHTS,
    CalibrationRecord,
    generate_candidate_weights,
    run_calibration,
)


def test_candidate_weights_are_non_negative_and_sum_to_one() -> None:
    cands = generate_candidate_weights()
    assert cands[0] == BASELINE_WEIGHTS
    for w in cands:
        assert all(v >= 0.0 for v in w.values())
        assert round(sum(w.values()), 4) == 1.0


def test_run_calibration_writes_reports_without_mutating_prod_config(tmp_path: Path) -> None:
    records = [
        CalibrationRecord("1", "url", True, 0.9, 0.85, 0.7, 0.5, 0.8),
        CalibrationRecord("2", "sms", True, 0.6, 0.8, 0.9, 0.4, 0.75),
        CalibrationRecord("3", "url", False, 0.1, 0.15, 0.1, 0.1, 0.5),
        CalibrationRecord("4", "sms", False, 0.15, 0.1, 0.15, 0.1, 0.45),
    ]
    report = run_calibration(records=records, reports_dir=tmp_path)
    assert report["status"] == "human_review_required_no_prod_mutation"
    assert (tmp_path / "calibration_report.json").exists()
    assert (tmp_path / "calibration_report.md").exists()
    assert report["recommended"]["metrics"]["fpr"] <= report["baseline"]["metrics"]["fpr"]
