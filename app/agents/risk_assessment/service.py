"""Service layer for Agent 9 (Risk Assessment): computes R, risk tier, and separate confidence."""

from __future__ import annotations

import statistics
from collections.abc import Sequence

from app.agents.orchestrator.schemas import AgentFinding, EvidenceItem
from app.agents.risk_assessment.schemas import (
    FORMULA_WEIGHTS,
    UNCALIBRATED_WARNING,
    ComponentScores,
    ConfidenceBreakdown,
    ConfidenceTier,
    RiskAssessmentOutput,
    RiskTier,
)
from app.agents.risk_assessment.tools import (
    compute_experimental_risk,
    deduplicate_evidence_items,
)

# Maps specialized agent codes (AG-01..AG-12) to the 5 experimental formula components.
AGENT_TO_COMPONENT: dict[str, str] = {
    "AG-11": "T",  # Historical Threat Intelligence
    "AG-01": "B",  # Email phishing / behavioral language
    "AG-03": "B",  # SMS / smishing behavioral language
    "AG-08": "B",  # Prompt-injection / behavioral cues
    "AG-02": "I",  # URL / DNS / RDAP / Infrastructure
    "AG-09": "I",  # Identity / account posture
    "AG-04": "C",  # Image authenticity
    "AG-05": "C",  # Audio authenticity
    "AG-06": "C",  # Video authenticity
    "AG-07": "C",  # Document inspector
    "AG-10": "S",  # Secret / Privacy redaction exposure
}


def map_risk_tier(risk_score: float | None) -> RiskTier:
    if risk_score is None:
        return "insufficient_data"
    if risk_score >= 80.0:
        return "critical"
    if risk_score >= 60.0:
        return "high"
    if risk_score >= 30.0:
        return "medium"
    return "low"


def extract_components_from_findings(findings: Sequence[AgentFinding]) -> ComponentScores:
    """Aggregate peak valid risk_signal per component (None when absent/unknown)."""
    buckets: dict[str, list[float]] = {k: [] for k in FORMULA_WEIGHTS}
    for f in findings:
        if f.status != "complete" or f.risk_signal is None:
            continue
        comp = AGENT_TO_COMPONENT.get(f.agent_code)
        if comp:
            buckets[comp].append(float(f.risk_signal))

    return ComponentScores(
        T=max(buckets["T"]) if buckets["T"] else None,
        B=max(buckets["B"]) if buckets["B"] else None,
        I=max(buckets["I"]) if buckets["I"] else None,
        C=max(buckets["C"]) if buckets["C"] else None,
        S=max(buckets["S"]) if buckets["S"] else None,
    )


def compute_confidence(
    components: ComponentScores,
    findings: Sequence[AgentFinding],
    *,
    stale_hit_count: int = 0,
) -> ConfidenceBreakdown:
    """Compute confidence independently of risk score via coverage, agreement, and penalties."""
    present_vals = [v for v in components.as_dict().values() if v is not None]
    coverage_ratio = round(len(present_vals) / len(FORMULA_WEIGHTS), 2)

    if not present_vals:
        return ConfidenceBreakdown(
            score=0.0,
            band="unverified",
            coverage_ratio=0.0,
            agreement_score=0.0,
            missing_data_penalty=100.0,
            stale_penalty=0.0,
        )

    # Agreement score: 100 when all active components align; drops with spread.
    if len(present_vals) >= 2:
        spread = statistics.pstdev(present_vals)
        agreement = max(0.0, min(100.0, 100.0 - spread * 1.4))
    else:
        agreement = 65.0

    unknown_or_failed = sum(1 for f in findings if f.status in {"unknown", "failed"})
    missing_penalty = round(min(60.0, (1.0 - coverage_ratio) * 45.0 + unknown_or_failed * 8.0), 1)
    stale_penalty = round(min(25.0, stale_hit_count * 7.5), 1)

    base = 0.50 * (coverage_ratio * 100.0) + 0.50 * agreement
    final_score = round(min(100.0, max(5.0, base - missing_penalty * 0.4 - stale_penalty)), 1)

    if final_score >= 78.0 and coverage_ratio >= 0.6:
        band: ConfidenceTier = "high"
    elif final_score >= 52.0:
        band = "moderate"
    elif final_score >= 25.0:
        band = "low"
    else:
        band = "unverified"

    return ConfidenceBreakdown(
        score=final_score,
        band=band,
        coverage_ratio=coverage_ratio,
        agreement_score=round(agreement, 1),
        missing_data_penalty=missing_penalty,
        stale_penalty=stale_penalty,
    )


class RiskAssessmentService:
    """Computes deduplicated evidence, experimental R score, tier, and separate confidence."""

    def assess(
        self,
        findings: Sequence[AgentFinding],
        *,
        components: ComponentScores | None = None,
        extra_evidence: Sequence[EvidenceItem] = (),
        stale_hit_count: int = 0,
    ) -> RiskAssessmentOutput:
        all_evidence: list[EvidenceItem] = list(extra_evidence)
        unknowns: list[str] = []
        limitations: list[str] = [UNCALIBRATED_WARNING]

        for f in findings:
            all_evidence.extend(f.evidence_citations)
            for u in f.unknowns:
                if u not in unknowns:
                    unknowns.append(u)
            for lim in f.limitations:
                if lim not in limitations:
                    limitations.append(lim)

        deduped, dropped = deduplicate_evidence_items(all_evidence)
        active_components = components or extract_components_from_findings(findings)
        risk_score, calibration = compute_experimental_risk(active_components)
        risk_level = map_risk_tier(risk_score)
        confidence = compute_confidence(
            active_components,
            findings,
            stale_hit_count=stale_hit_count,
        )

        if risk_level == "insufficient_data":
            unknowns.append("Insufficient verified component signals to compute a risk score.")
            summary = "Insufficient data to classify risk (status preserved as unknown)."
        else:
            summary = (
                f"Risk tier '{risk_level}' (experimental R={risk_score}) with separate "
                f"confidence={confidence.score} ({confidence.band})."
            )

        return RiskAssessmentOutput(
            risk_level=risk_level,
            risk_score=risk_score,
            confidence=confidence,
            components=active_components,
            calibration=calibration,
            deduplicated_evidence=deduped,
            dropped_duplicate_count=dropped,
            unknowns=unknowns,
            limitations=limitations,
            summary=summary,
        )
