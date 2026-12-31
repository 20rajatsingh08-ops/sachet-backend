"""Unit tests for evals/metrics.py statistical and calibration math."""

from __future__ import annotations

from evals.metrics import (
    EvalPrediction,
    aggregate_eval_report,
    compute_calibration_metrics,
    compute_classification_metrics,
    compute_latency_percentiles,
    compute_system_metrics,
)


def test_perfect_and_all_wrong_classifiers() -> None:
    perfect = [
        EvalPrediction("1", "AG-01", "url", True, True, 1.0, 10.0),
        EvalPrediction("2", "AG-01", "url", False, False, 0.0, 20.0),
    ]
    m_perf = compute_classification_metrics(perfect)
    assert (m_perf["TP"], m_perf["FP"], m_perf["TN"], m_perf["FN"]) == (1, 0, 1, 0)
    assert m_perf["precision"] == 1.0
    assert m_perf["recall"] == 1.0
    assert m_perf["f1_score"] == 1.0
    assert m_perf["false_positive_rate"] == 0.0
    assert m_perf["false_negative_rate"] == 0.0

    wrong = [
        EvalPrediction("1", "AG-01", "url", True, False, 0.0, 10.0),
        EvalPrediction("2", "AG-01", "url", False, True, 1.0, 20.0),
    ]
    m_wrong = compute_classification_metrics(wrong)
    assert (m_wrong["TP"], m_wrong["FP"], m_wrong["TN"], m_wrong["FN"]) == (0, 1, 0, 1)
    assert m_wrong["precision"] == 0.0
    assert m_wrong["recall"] == 0.0
    assert m_wrong["false_positive_rate"] == 1.0
    assert m_wrong["false_negative_rate"] == 1.0


def test_ece_10_bin_math_and_brier_score() -> None:
    preds = [
        EvalPrediction("1", "AG-02", "sms", True, True, 0.85, 5.0),
        EvalPrediction("2", "AG-02", "sms", False, True, 0.85, 5.0),
        EvalPrediction("3", "AG-02", "sms", False, False, 0.15, 5.0),
    ]
    cal = compute_calibration_metrics(preds, num_bins=10)
    assert len(cal["reliability_bins"]) == 10
    assert cal["reliability_bins"][8]["bin"] == "80-90%"
    assert cal["reliability_bins"][8]["count"] == 2
    assert cal["reliability_bins"][8]["avg_confidence"] == 0.85
    assert cal["reliability_bins"][8]["actual_accuracy"] == 0.5
    # ECE = (2/3)*|0.5 - 0.85| + (1/3)*|0.0 - 0.15| = 0.23333 + 0.05 = 0.2833
    assert cal["expected_calibration_error"] == 0.2833
    assert cal["brier_score"] > 0.0


def test_divide_by_zero_and_operational_metrics() -> None:
    empty_cls = compute_classification_metrics([])
    assert empty_cls["precision"] == 0.0
    assert empty_cls["f1_score"] == 0.0
    assert compute_calibration_metrics([])["ece"] == 0.0
    assert compute_latency_percentiles([])["p95_latency_ms"] == 0.0
    assert compute_system_metrics([])["unknown_rate"] == 0.0

    preds = [
        EvalPrediction("1", "AG-01", "url", True, True, 0.9, 10.0, failed=False, is_unknown=False, total_claims=2, grounded_claims=2),
        EvalPrediction("2", "AG-02", "sms", False, False, 0.2, 30.0, failed=True, is_unknown=True, total_claims=2, grounded_claims=1),
    ]
    report = aggregate_eval_report(preds)
    assert "url" in report["per_category"]
    assert "sms" in report["per_category"]
    assert report["overall"]["avg_latency_ms"] == 20.0
    assert report["overall"]["p95_latency_ms"] == 30.0
    assert report["overall"]["agent_failure_rate"] == 0.5
    assert report["overall"]["unknown_rate"] == 0.5
    assert report["overall"]["grounded_evidence_pct"] == 75.0
