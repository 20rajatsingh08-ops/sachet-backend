"""Service layer for Agent 10: deterministic grounded report builder separating facts/cues/unknowns."""

from __future__ import annotations

from collections.abc import Sequence

from app.agents.explanation.schemas import (
    EXPLANATION_LIMITATION_NOTE,
    EvidenceCitation,
    ExplanationInput,
    ExplanationOutput,
)
from app.agents.explanation.tools import (
    lookup_safer_alternatives,
    validate_and_filter_citations,
)
from app.core.logging import scrub_text


class ExplanationService:
    """Builds grounded explanations keeping confirmed findings, indicators, and unknowns separate."""

    def build_report(
        self,
        inp: ExplanationInput,
        *,
        candidate_citations: Sequence[EvidenceCitation] | None = None,
    ) -> ExplanationOutput:
        confirmed: list[str] = []
        indicators: list[str] = []
        unknowns: list[str] = []
        limitations: list[str] = [EXPLANATION_LIMITATION_NOTE]
        raw_citations: list[EvidenceCitation] = []

        for finding in inp.agent_findings:
            if finding.status in {"unknown", "failed", "skipped"}:
                if finding.unknowns:
                    for u in finding.unknowns:
                        safe_u = scrub_text(u)
                        if safe_u not in unknowns:
                            unknowns.append(safe_u)
                else:
                    unknowns.append(f"{finding.agent_code}: {finding.status} (evidence unavailable).")
            for lim in finding.limitations:
                safe_lim = scrub_text(lim)
                if safe_lim not in limitations:
                    limitations.append(safe_lim)
            for u in finding.unknowns:
                safe_u = scrub_text(u)
                if safe_u not in unknowns:
                    unknowns.append(safe_u)

            for ev in finding.evidence_citations:
                item_text = scrub_text(f"[{ev.source}] {ev.label}: {ev.detail}")
                if ev.reliability == "A" and ev.severity in {"critical", "high"}:
                    confirmed.append(item_text)
                else:
                    indicators.append(item_text)
                raw_citations.append(
                    EvidenceCitation(
                        source_agent=ev.source,
                        finding_id=ev.id,
                        excerpt=scrub_text(ev.detail)[:240],
                        verified=True,
                        reliability=ev.reliability,
                    )
                )

        # Validate caller-supplied or extracted citations strictly against actual upstream IDs.
        citations_to_check = list(candidate_citations) if candidate_citations is not None else raw_citations
        verified_citations, dropped = validate_and_filter_citations(
            citations_to_check,
            inp.agent_findings,
            known_indicator_ids=inp.threat_indicator_ids,
        )

        risk_level = inp.risk_assessment.risk_level if inp.risk_assessment else "unknown"
        conf_pct = inp.risk_assessment.confidence_percent if inp.risk_assessment else None
        alternatives = lookup_safer_alternatives(
            inp.modality,
            claimed_brand_or_topic=inp.claimed_brand_or_topic,
            findings=inp.agent_findings,
        )

        if not confirmed and not indicators and not inp.agent_findings:
            return ExplanationOutput(
                status="unknown",
                summary="Insufficient upstream evidence to generate a verified risk explanation.",
                why_it_matters="Without verified agent findings, safety cannot be established.",
                potential_consequences=["Proceeding without verification may expose credentials or data."],
                recommended_actions=["Verify the target manually through an official independent channel."],
                unknowns=unknowns or ["No upstream agent findings were supplied."],
                limitations=limitations,
                citations=[],
                dropped_unverified_citations=dropped,
                safer_alternatives=alternatives,
            )

        if risk_level in {"critical", "high"}:
            why = "High-risk cues were observed across upstream checks; acting before verifying could cause account or financial harm."
            consequences = [
                "Possible credential harvesting or unauthorized account access.",
                "Potential financial loss or exposure of sensitive personal/organizational data.",
            ]
            actions = [
                "Do not click links, enter passwords, or transfer funds based on this item.",
                "Verify directly via an official bookmarked portal or trusted phone number.",
            ]
        elif risk_level == "medium":
            why = "Moderate or mixed indicators warrant cautious review before taking action."
            consequences = ["Potential exposure if suspicious cues turn out to be malicious."]
            actions = ["Cross-check sender details and review listed unknowns before proceeding."]
        elif risk_level == "low":
            why = "Current checks found few risk cues, but absence of strong hits never guarantees safety."
            consequences = ["Residual risk remains if threats are newly created or unindexed."]
            actions = ["Continue verifying sensitive requests via trusted bookmarks."]
        else:
            why = "Key checks returned unknown or incomplete data; unknown must never be treated as safe."
            consequences = ["Unverified targets may still carry hidden phishing, malware, or privacy risks."]
            actions = ["Treat as unverified and corroborate independently before trusting."]

        conf_note = f" (confidence={conf_pct}%)" if conf_pct is not None else " (confidence=unverified)"
        summary = (
            f"Risk classification: '{risk_level}'{conf_note}. "
            f"Confirmed findings: {len(confirmed)}; supporting indicators: {len(indicators)}; "
            f"unknowns: {len(unknowns)}."
        )

        return ExplanationOutput(
            status="complete" if (confirmed or indicators or risk_level != "unknown") else "unknown",
            summary=summary,
            why_it_matters=why,
            potential_consequences=consequences,
            recommended_actions=actions,
            confirmed_findings=confirmed,
            indicators=indicators,
            unknowns=unknowns,
            limitations=limitations,
            citations=verified_citations,
            dropped_unverified_citations=dropped,
            safer_alternatives=alternatives,
            generation_backend="deterministic_fallback",
        )
