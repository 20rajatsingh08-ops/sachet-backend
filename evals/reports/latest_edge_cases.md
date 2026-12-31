# SACHET — Benchmark Evaluation Report

> **Status:** `preliminary_synthetic`  
> **Generated:** `2026-12-28T09:31:54.974323+00:00`  
> **Notice:** Synthetic offline benchmark fixtures only; does not represent production accuracy.

## Overall Metrics

| Metric | Value |
| :--- | :--- |
| Samples | 13 |
| Precision / Recall / F1 | 1.0 / 1.0 / 1.0 |
| FPR / FNR | 0.0 / 0.0 |
| Brier Score / ECE | 0.0569 / 0.1892 |
| Latency (p50 / p95 / p99 ms) | 0.08 / 1.11 / 1.11 |
| API Availability % | 100.0% |
| Agent Failure Rate % | 0.0% |
| Avg Cost per Scan (USD) | $0.0 |
| Grounded-Evidence % | 100.0% |

## Per-Agent Summary (AG-01 to AG-12)

| Agent | Count | Precision | Recall | F1 | Brier | p95 (ms) | Grounded % |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| AG-01 | 5 | 1.0 | 1.0 | 1.0 | 0.0905 | 0.11 | 100.0% |
| AG-02 | 5 | 1.0 | 1.0 | 1.0 | 0.0514 | 0.12 | 100.0% |
| AG-05 | 3 | 1.0 | 1.0 | 1.0 | 0.01 | 1.11 | 100.0% |

## Governance & Non-Advertising Caveat
- **Benchmark Status:** `preliminary_synthetic` (`count=13`)
- **Upgrade Rule:** Upgrade benchmark_status to 'calibrated_offline_benchmark' only once >= 200 balanced real-world samples are evaluated.
- **Non-Advertising Rule:** Do not advertise preliminary/synthetic scores as production accuracy until calibrated on >= 200 balanced real-world samples.
