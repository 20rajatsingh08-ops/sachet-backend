"""Service layer for Agent 3 (Digital Identity Protection / AG-09)."""

from __future__ import annotations

from app.agents.identity_protection.schemas import (
    ANONYMITY_REFUSAL_NOTE,
    IDENTITY_LIMITATION_NOTE,
    DomainVerificationMeta,
    IdentityCheckInput,
    IdentityFindingOutput,
)
from app.agents.identity_protection.tools import (
    check_anonymity_guard,
    compare_against_allowlist,
    detect_header_mismatches,
    extract_domain_from_email,
    verify_domain_dns_rdap,
)
from app.agents.orchestrator.schemas import EvidenceItem
from app.core.logging import get_logger

logger = get_logger("cyberguard.identity_protection.service")


class IdentityProtectionService:
    """Separates verified org mismatches from low-evidence similarities & enforces anonymity guard."""

    def analyze(self, inp: IdentityCheckInput) -> IdentityFindingOutput:
        # Strict anonymity guardrail MUST run first.
        refusal = check_anonymity_guard(inp)
        if refusal is not None:
            return IdentityFindingOutput(
                status="skipped",
                anonymity_refused=True,
                risk_signal=None,
                confidence=None,
                unknowns=[refusal],
                limitations=[ANONYMITY_REFUSAL_NOTE, IDENTITY_LIMITATION_NOTE],
                summary="Request skipped to protect anonymous individuals (no lawful basis).",
            )

        observed_domain = inp.domain.strip().lower().rstrip(".") or extract_domain_from_email(
            inp.sender_email
        )
        logger.info(
            "identity.analyze.start",
            extra={
                "extra_fields": {
                    "task_id": inp.task_id,
                    "has_domain": bool(observed_domain),
                    "has_claimed_org": bool(inp.claimed_org),
                }
            },
        )

        if not observed_domain and not inp.display_name and not inp.claimed_org:
            return IdentityFindingOutput(
                status="unknown",
                risk_signal=None,
                confidence=None,
                unknowns=["No sender domain, email, display name, or claimed organization supplied."],
                limitations=[IDENTITY_LIMITATION_NOTE],
                summary="Insufficient identity metadata to evaluate.",
            )

        mismatches = detect_header_mismatches(inp, allowlist=inp.allowlist_domains)
        similarities = compare_against_allowlist(observed_domain, allowlist=inp.allowlist_domains)
        verification = (
            verify_domain_dns_rdap(observed_domain)
            if (inp.include_dns_rdap and observed_domain)
            else DomainVerificationMeta(note="DNS/RDAP check skipped.")
        )

        unknowns: list[str] = []
        evidence: list[EvidenceItem] = []
        score = 8.0

        # Verified org mismatches carry reliability grade A.
        for idx, mm in enumerate(mismatches, start=1):
            score += 36.0 if mm.verified_org_mismatch else 20.0
            evidence.append(
                EvidenceItem(
                    id=f"ev-{inp.task_id}-mm-{idx}",
                    label=mm.mismatch_type.replace("_", " ").title(),
                    detail=mm.detail,
                    severity=mm.severity,
                    source="AG-09",
                    reliability="A" if mm.verified_org_mismatch else "B",
                )
            )

        # Lookalike similarities separated from verified mismatches (low_similarity = grade C).
        for idx, sim in enumerate(similarities, start=1):
            if sim.match_kind == "exact_match":
                continue
            if sim.match_kind == "homoglyph":
                score += 42.0
                evidence.append(
                    EvidenceItem(
                        id=f"ev-{inp.task_id}-sim-{idx}",
                        label=f"Homoglyph lookalike of {sim.claimed_domain}",
                        detail=f"Observed '{sim.observed_domain}' folds to '{sim.normalized_observed}' (JW={sim.jaro_winkler_similarity}).",
                        severity="critical",
                        source="AG-09",
                        reliability="A",
                    )
                )
            elif sim.match_kind in {"tld_swap", "typosquat"}:
                score += 32.0
                evidence.append(
                    EvidenceItem(
                        id=f"ev-{inp.task_id}-sim-{idx}",
                        label=f"{sim.match_kind.replace('_', ' ').title()} of {sim.claimed_domain}",
                        detail=f"Observed '{sim.observed_domain}' (dist={sim.levenshtein_distance}, JW={sim.jaro_winkler_similarity}).",
                        severity="high",
                        source="AG-09",
                        reliability="B",
                    )
                )
            elif sim.match_kind == "low_similarity":
                evidence.append(
                    EvidenceItem(
                        id=f"ev-{inp.task_id}-sim-{idx}",
                        label=f"Low-evidence similarity to {sim.claimed_domain}",
                        detail=f"Weak lexical similarity only (JW={sim.jaro_winkler_similarity}); not proof of impersonation.",
                        severity="low",
                        source="AG-09",
                        reliability="C",
                    )
                )

        if verification.dns_status == "unknown":
            unknowns.append(f"DNS verification unavailable ({verification.note or 'unknown'}).")
        if verification.rdap_status == "unknown":
            unknowns.append("RDAP domain registration age unavailable.")

        final_score = round(min(100.0, score), 1)
        confidence = 84.0 if (mismatches and not unknowns) else (68.0 if mismatches or similarities else 55.0)
        summary = (
            f"Identity check found {len(mismatches)} mismatch(es) and "
            f"{sum(1 for s in similarities if s.match_kind != 'exact_match')} similarity match(es)."
        )
        return IdentityFindingOutput(
            status="complete",
            mismatches=mismatches,
            similarities=similarities,
            domain_verification=verification,
            risk_signal=final_score,
            confidence=confidence,
            evidence_citations=evidence,
            unknowns=unknowns,
            limitations=[IDENTITY_LIMITATION_NOTE],
            summary=summary,
        )
