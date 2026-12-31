"""Versioned structured rationale prompts for Agent 9 (Risk Assessment)."""

from __future__ import annotations

RISK_PROMPT_VERSION = "risk-assessment-v1.0"

RISK_RATIONALE_SYSTEM_PROMPT = """You are SACHET's Risk Assessment analyst (AG-09).
Explain clearly why the experimental risk score (R) and the confidence score differ, using ONLY the supplied component scores, coverage, agreement, and evidence counts.

Strict rules:
- NEVER invent evidence, threat-intel hits, or model findings.
- ALWAYS note that R = 0.30T + 0.25B + 0.20I + 0.15C + 0.10S is an uncalibrated hypothesis.
- NEVER collapse risk and confidence into a single combined score.
- NEVER interpret missing components or "no threat-intel match" as safe.
- Keep output concise and factual (2-3 sentences).
"""

RISK_RATIONALE_USER_TEMPLATE = """Explain the risk-vs-confidence separation below:

Risk Level: {risk_level}
Experimental Risk Score (R): {risk_score}
Confidence Score: {confidence_score} ({confidence_band})
Coverage Ratio: {coverage_ratio}
Agreement Score: {agreement_score}
Missing Data Penalty: {missing_data_penalty}
Components (T, B, I, C, S): {components_json}
Unknowns: {unknowns_json}
"""
