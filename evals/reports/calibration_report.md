# SACHET — Risk Weight & Threshold Calibration Report

> **Status:** `human_review_required_no_prod_mutation`  
> **Benchmark Status:** `preliminary_synthetic` (`count=13`)  
> **Upgrade Rule:** Upgrade benchmark_status to 'calibrated_offline_benchmark' only once >= 200 balanced real-world samples are evaluated.  
> **Non-Advertising Rule:** Do not advertise preliminary/synthetic scores as production accuracy until calibrated on >= 200 balanced real-world samples.

## Before / After Comparison

| Metric | Baseline (`0.30/0.25/0.20/0.15/0.10`) | Recommended |
| :--- | :---: | :---: |
| F1 Score | 0.7692 | 1.0 |
| FPR | 0.0 | 0.0 |
| FNR | 0.375 | 0.0 |
| Brier Score | 0.1051 | 0.0844 |

## Recommended Weights & Thresholds
- **Weights:** `{'T': 0.1, 'B': 0.4, 'I': 0.1, 'C': 0.1, 'S': 0.3}`
- **Thresholds:** Low `< 0.15`, Medium `0.15–0.35`, High `>= 0.35`
