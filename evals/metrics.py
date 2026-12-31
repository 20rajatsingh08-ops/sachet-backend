"""Metrics calculator for SACHET agent & system-level evaluations."""

from __future__ import annotations

import math
from collections import defaultdict
from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class EvalPrediction:
    sample_id: str
    agent_id: str
    modality: str
    expected_positive: bool
    predicted_positive: bool
    risk_score: float  # normalized [0.0, 1.0]
    latency_ms: float
    available: bool = True
    failed: bool = False
    cost_usd: float = 0.0
    total_claims: int = 1
    grounded_claims: int = 1
    is_unknown: bool = False


def compute_classification_metrics(preds: list[EvalPrediction]) -> dict[str, float | int]:
    tp = sum(1 for p in preds if p.expected_positive and p.predicted_positive)
    fp = sum(1 for p in preds if not p.expected_positive and p.predicted_positive)
    tn = sum(1 for p in preds if not p.expected_positive and not p.predicted_positive)
    fn = sum(1 for p in preds if p.expected_positive and not p.predicted_positive)

    precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    recall = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    f1 = (
        (2 * precision * recall / (precision + recall))
        if (precision + recall) > 0
        else 0.0
    )
    fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0
    fnr = fn / (fn + tp) if (fn + tp) > 0 else 0.0

    return {
        "count": len(preds),
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
        "TP": tp,
        "FP": fp,
        "TN": tn,
        "FN": fn,
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1": round(f1, 4),
        "f1_score": round(f1, 4),
        "fpr": round(fpr, 4),
        "fnr": round(fnr, 4),
        "false_positive_rate": round(fpr, 4),
        "false_negative_rate": round(fnr, 4),
    }


def compute_calibration_metrics(
    preds: list[EvalPrediction], *, num_bins: int = 10
) -> dict[str, Any]:
    bins_summary: list[dict[str, Any]] = []
    if not preds:
        for b in range(num_bins):
            low_pct = round(b * (100 / num_bins))
            high_pct = round((b + 1) * (100 / num_bins))
            bins_summary.append(
                {
                    "bin": f"{low_pct}-{high_pct}%",
                    "count": 0,
                    "avg_confidence": 0.0,
                    "actual_accuracy": 0.0,
                }
            )
        return {
            "brier_score": 0.0,
            "ece": 0.0,
            "expected_calibration_error": 0.0,
            "reliability_bins": bins_summary,
        }

    n = len(preds)
    brier = sum(
        (max(0.0, min(1.0, p.risk_score)) - (1.0 if p.expected_positive else 0.0)) ** 2
        for p in preds
    ) / n

    ece = 0.0
    for b in range(num_bins):
        low = b / num_bins
        high = (b + 1) / num_bins
        low_pct = round(low * 100)
        high_pct = round(high * 100)
        bucket = [
            p
            for p in preds
            if (low <= p.risk_score < high) or (b == num_bins - 1 and p.risk_score >= 1.0)
        ]
        if not bucket:
            bins_summary.append(
                {
                    "bin": f"{low_pct}-{high_pct}%",
                    "count": 0,
                    "avg_confidence": 0.0,
                    "actual_accuracy": 0.0,
                }
            )
            continue

        avg_conf = sum(max(0.0, min(1.0, p.risk_score)) for p in bucket) / len(bucket)
        avg_acc = sum(1.0 if p.expected_positive else 0.0 for p in bucket) / len(bucket)
        ece += (len(bucket) / n) * abs(avg_acc - avg_conf)
        bins_summary.append(
            {
                "bin": f"{low_pct}-{high_pct}%",
                "count": len(bucket),
                "avg_confidence": round(avg_conf, 4),
                "actual_accuracy": round(avg_acc, 4),
            }
        )

    return {
        "brier_score": round(brier, 4),
        "ece": round(ece, 4),
        "expected_calibration_error": round(ece, 4),
        "reliability_bins": bins_summary,
    }


def compute_latency_percentiles(latencies_ms: list[float]) -> dict[str, float]:
    if not latencies_ms:
        return {
            "avg_latency_ms": 0.0,
            "p50_ms": 0.0,
            "p95_ms": 0.0,
            "p95_latency_ms": 0.0,
            "p99_ms": 0.0,
        }
    ordered = sorted(latencies_ms)
    avg_ms = sum(ordered) / len(ordered)

    def _pct(pct: float) -> float:
        idx = max(0, min(len(ordered) - 1, math.ceil((pct / 100.0) * len(ordered)) - 1))
        return round(ordered[idx], 2)

    p95 = _pct(95)
    return {
        "avg_latency_ms": round(avg_ms, 2),
        "p50_ms": _pct(50),
        "p95_ms": p95,
        "p95_latency_ms": p95,
        "p99_ms": _pct(99),
    }


def compute_system_metrics(preds: list[EvalPrediction]) -> dict[str, float]:
    if not preds:
        return {
            "api_availability_pct": 100.0,
            "agent_failure_rate_pct": 0.0,
            "agent_failure_rate": 0.0,
            "avg_cost_per_scan_usd": 0.0,
            "grounded_evidence_pct": 100.0,
            "unknown_rate": 0.0,
        }

    n = len(preds)
    avail = sum(1 for p in preds if p.available) / n * 100.0
    fail_ratio = sum(1 for p in preds if p.failed) / n
    unknown_ratio = sum(1 for p in preds if p.is_unknown) / n
    avg_cost = sum(p.cost_usd for p in preds) / n
    total_claims = sum(p.total_claims for p in preds)
    grounded_claims = sum(p.grounded_claims for p in preds)
    grounded_pct = (grounded_claims / total_claims * 100.0) if total_claims > 0 else 100.0

    return {
        "api_availability_pct": round(avail, 2),
        "agent_failure_rate_pct": round(fail_ratio * 100.0, 2),
        "agent_failure_rate": round(fail_ratio, 4),
        "avg_cost_per_scan_usd": round(avg_cost, 6),
        "grounded_evidence_pct": round(grounded_pct, 2),
        "unknown_rate": round(unknown_ratio, 4),
    }


def _summarize_group(group: list[EvalPrediction]) -> dict[str, Any]:
    return {
        **compute_classification_metrics(group),
        **compute_calibration_metrics(group, num_bins=10),
        **compute_latency_percentiles([g.latency_ms for g in group]),
        **compute_system_metrics(group),
    }


def aggregate_eval_report(preds: list[EvalPrediction]) -> dict[str, Any]:
    by_agent: dict[str, list[EvalPrediction]] = defaultdict(list)
    by_category: dict[str, list[EvalPrediction]] = defaultdict(list)
    for p in preds:
        by_agent[p.agent_id].append(p)
        by_category[p.modality].append(p)

    per_agent_summary = {
        agent_id: _summarize_group(by_agent[agent_id])
        for agent_id in sorted(by_agent.keys())
    }
    per_category_summary = {
        category: _summarize_group(by_category[category])
        for category in sorted(by_category.keys())
    }

    overall = _summarize_group(preds)
    return {
        "benchmark_status": "preliminary_synthetic",
        "overall": overall,
        "per_agent": per_agent_summary,
        "per_category": per_category_summary,
    }
