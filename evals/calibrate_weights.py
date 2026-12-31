"""Offline risk-weight & threshold calibration script for AG-09 (human-review only)."""

from __future__ import annotations

import argparse
import json
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from evals.metrics import EvalPrediction, compute_calibration_metrics, compute_classification_metrics

EVALS_DIR = Path(__file__).resolve().parent
DEFAULT_REPORTS_DIR = EVALS_DIR / "reports"

BASELINE_WEIGHTS: dict[str, float] = {
    "T": 0.30,
    "B": 0.25,
    "I": 0.20,
    "C": 0.15,
    "S": 0.10,
}

BASELINE_THRESHOLDS: dict[str, float] = {
    "low_max": 0.35,
    "medium_max": 0.65,
    "high_min": 0.65,
}


@dataclass(frozen=True)
class CalibrationRecord:
    sample_id: str
    category: str
    expected_positive: bool
    T: float
    B: float
    I: float
    C: float
    S: float


def load_prediction_artifacts(
    reports_dir: Path = DEFAULT_REPORTS_DIR,
    *,
    predictions_path: Path | None = None,
) -> list[CalibrationRecord]:
    """Load anonymized predictions_*.jsonl files and derive normalized [0,1] component vectors."""
    records: list[CalibrationRecord] = []
    paths = [predictions_path] if predictions_path is not None else sorted(reports_dir.glob("predictions_*.jsonl"))
    for path in paths:
        for line in path.read_text(encoding="utf-8").splitlines():
            stripped = line.strip()
            if not stripped:
                continue
            row = json.loads(stripped)
            expected = str(row.get("expected_label", "")).lower() in {"malicious", "pii_present"}
            risk = max(0.0, min(1.0, float(row.get("risk_score", 0.0))))
            conf = float(row.get("confidence_percent") or 50.0) / 100.0
            cat = str(row.get("category", "url")).lower()

            # Use explicit component scores if present, else derive deterministic proxies.
            t_val = float(row.get("T", risk * 0.9 if cat == "url" else risk * 0.7))
            b_val = float(row.get("B", risk))
            i_val = float(row.get("I", risk * 0.85 if cat in {"sms", "email"} else risk * 0.6))
            c_val = float(row.get("C", risk * 0.5))
            s_val = float(row.get("S", conf if row.get("evidence_grounded", True) else 0.2))

            records.append(
                CalibrationRecord(
                    sample_id=str(row.get("sample_id", "")),
                    category=cat,
                    expected_positive=expected,
                    T=max(0.0, min(1.0, t_val)),
                    B=max(0.0, min(1.0, b_val)),
                    I=max(0.0, min(1.0, i_val)),
                    C=max(0.0, min(1.0, c_val)),
                    S=max(0.0, min(1.0, s_val)),
                )
            )
    return records


def score_record(rec: CalibrationRecord, weights: dict[str, float]) -> float:
    r = (
        weights["T"] * rec.T
        + weights["B"] * rec.B
        + weights["I"] * rec.I
        + weights["C"] * rec.C
        + weights["S"] * rec.S
    )
    return round(max(0.0, min(1.0, r)), 4)


def evaluate_weights_and_threshold(
    records: list[CalibrationRecord],
    weights: dict[str, float],
    positive_threshold: float,
) -> dict[str, Any]:
    preds = []
    for rec in records:
        r = score_record(rec, weights)
        preds.append(
            EvalPrediction(
                sample_id=rec.sample_id,
                agent_id="AG-09",
                modality=rec.category,
                expected_positive=rec.expected_positive,
                predicted_positive=r >= positive_threshold,
                risk_score=r,
                latency_ms=0.1,
            )
        )
    cls = compute_classification_metrics(preds)
    cal = compute_calibration_metrics(preds, num_bins=10)
    return {
        "f1": cls["f1_score"],
        "fpr": cls["false_positive_rate"],
        "fnr": cls["false_negative_rate"],
        "precision": cls["precision"],
        "recall": cls["recall"],
        "brier_score": cal["brier_score"],
        "ece": cal["expected_calibration_error"],
    }


def generate_candidate_weights() -> list[dict[str, float]]:
    """Bounded grid of non-negative weights summing to 1.0 (step=0.10 + baseline)."""
    candidates: list[dict[str, float]] = [dict(BASELINE_WEIGHTS)]
    steps = [0.10, 0.20, 0.30, 0.40]
    for t in steps:
        for b in steps:
            for i in [0.10, 0.20, 0.30]:
                for c in [0.10, 0.20]:
                    s = round(1.0 - (t + b + i + c), 4)
                    if 0.05 <= s <= 0.30:
                        candidates.append({"T": t, "B": b, "I": i, "C": c, "S": s})
    return candidates


def run_calibration(
    *,
    records: list[CalibrationRecord] | None = None,
    reports_dir: Path = DEFAULT_REPORTS_DIR,
    predictions_path: Path | None = None,
) -> dict[str, Any]:
    active_records = (
        records
        if records is not None
        else load_prediction_artifacts(reports_dir, predictions_path=predictions_path)
    )
    if not active_records:
        raise ValueError("No prediction records found in evals/reports/predictions_*.jsonl.")

    baseline_metrics = evaluate_weights_and_threshold(
        active_records, BASELINE_WEIGHTS, BASELINE_THRESHOLDS["medium_max"]
    )

    best_weights = dict(BASELINE_WEIGHTS)
    best_threshold = BASELINE_THRESHOLDS["medium_max"]
    best_metrics = dict(baseline_metrics)
    best_objective = (-baseline_metrics["fpr"], baseline_metrics["f1"], -baseline_metrics["brier_score"])

    for cand in generate_candidate_weights():
        for thresh in (0.35, 0.45, 0.55, 0.65):
            metrics = evaluate_weights_and_threshold(active_records, cand, thresh)
            # Prioritize low FPR, then high F1, then lower Brier Score.
            objective = (-metrics["fpr"], metrics["f1"], -metrics["brier_score"])
            if objective > best_objective:
                best_objective = objective
                best_weights = cand
                best_threshold = thresh
                best_metrics = metrics

    low_max = round(max(0.15, best_threshold - 0.20), 2)
    recommended_thresholds = {
        "low_max": low_max,
        "medium_max": best_threshold,
        "high_min": best_threshold,
    }

    pos_count = sum(1 for r in active_records if r.expected_positive)
    neg_count = len(active_records) - pos_count
    minority_ratio = (
        min(pos_count, neg_count) / len(active_records) if active_records else 0.0
    )
    is_balanced = minority_ratio >= 0.30
    meets_gate = len(active_records) >= 200 and is_balanced

    benchmark_status = (
        "calibrated_offline_benchmark" if meets_gate else "preliminary_synthetic"
    )
    report: dict[str, Any] = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "benchmark_status": benchmark_status,
        "class_balance": {
            "positive": pos_count,
            "negative": neg_count,
            "minority_ratio": round(minority_ratio, 4),
            "balanced": is_balanced,
            "min_ratio_required": 0.30,
        },
        "upgrade_rule": (
            "Upgrade benchmark_status to 'calibrated_offline_benchmark' only once >= 200 balanced real-world samples (minority ratio >= 0.30) are evaluated."
        ),
        "status": "human_review_required_no_prod_mutation",
        "sample_count": len(active_records),
        "baseline": {
            "weights": BASELINE_WEIGHTS,
            "thresholds": BASELINE_THRESHOLDS,
            "metrics": baseline_metrics,
        },
        "recommended": {
            "weights": best_weights,
            "thresholds": recommended_thresholds,
            "metrics": best_metrics,
        },
    }

    reports_dir.mkdir(parents=True, exist_ok=True)
    (reports_dir / "calibration_report.json").write_text(
        json.dumps(report, indent=2), encoding="utf-8"
    )
    md = "\n".join(
        [
            "# SACHET — Risk Weight & Threshold Calibration Report",
            "",
            f"> **Status:** `{report['status']}`  ",
            f"> **Benchmark Status:** `{benchmark_status}` (`count={report['sample_count']}`)  ",
            f"> **Upgrade Rule:** {report['upgrade_rule']}  ",
            "> **Non-Advertising Rule:** Do not advertise preliminary/synthetic scores as production accuracy until calibrated on >= 200 balanced real-world samples.",
            "",
            "## Before / After Comparison",
            "",
            "| Metric | Baseline (`0.30/0.25/0.20/0.15/0.10`) | Recommended |",
            "| :--- | :---: | :---: |",
            f"| F1 Score | {baseline_metrics['f1']} | {best_metrics['f1']} |",
            f"| FPR | {baseline_metrics['fpr']} | {best_metrics['fpr']} |",
            f"| FNR | {baseline_metrics['fnr']} | {best_metrics['fnr']} |",
            f"| Brier Score | {baseline_metrics['brier_score']} | {best_metrics['brier_score']} |",
            "",
            "## Recommended Weights & Thresholds",
            f"- **Weights:** `{best_weights}`",
            f"- **Thresholds:** Low `< {low_max}`, Medium `{low_max}–{best_threshold}`, High `>= {best_threshold}`",
            "",
        ]
    )
    (reports_dir / "calibration_report.md").write_text(md, encoding="utf-8")
    return report


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="SACHET Offline Calibration Runner")
    parser.add_argument(
        "--predictions",
        type=Path,
        default=None,
        help="Optional specific predictions_*.jsonl file",
    )
    args = parser.parse_args()
    out = run_calibration(predictions_path=args.predictions)
    print(json.dumps(out, indent=2))
