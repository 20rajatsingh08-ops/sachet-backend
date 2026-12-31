"""Deterministic citation validator and curated safer-alternative registry."""

from __future__ import annotations

from collections.abc import Sequence

from app.agents.explanation.schemas import AlternativeOption, EvidenceCitation
from app.agents.orchestrator.schemas import AgentFinding
from app.core.logging import scrub_text

# Template style tokens reference CSS :root variables only (zero hardcoded hex values).
REPORT_STYLE_TOKENS: dict[str, str] = {
    "surface": "var(--surface-1)",
    "surfaceElevated": "var(--surface-2)",
    "textPrimary": "var(--text-primary)",
    "textMuted": "var(--text-muted)",
    "border": "var(--border-subtle)",
    "accent": "var(--accent-cyan)",
    "danger": "var(--danger)",
}

_OFFICIAL_WEBSITE_ALTERNATIVES: dict[str, AlternativeOption] = {
    "microsoft": AlternativeOption(
        name="Microsoft Official Account Portal",
        official_url="https://account.microsoft.com/",
        reason="Official portal for verifying account security alerts instead of clicking message links.",
        tradeoffs="Requires manual bookmark navigation or typing the address directly.",
    ),
    "google": AlternativeOption(
        name="Google Account Security Checkup",
        official_url="https://myaccount.google.com/security-checkup",
        reason="Official portal for inspecting sign-in alerts and 2-Step Verification settings.",
        tradeoffs="Requires signing in directly through your trusted browser.",
    ),
    "apple": AlternativeOption(
        name="Apple Account Portal",
        official_url="https://account.apple.com/",
        reason="Official portal for Apple ID security and billing verification.",
        tradeoffs="Requires manual navigation without relying on SMS/email links.",
    ),
    "paypal": AlternativeOption(
        name="PayPal Official Resolution Center",
        official_url="https://www.paypal.com/disputes/",
        reason="Official site for checking invoices, disputes, and payment alerts.",
        tradeoffs="Requires manual login directly at paypal.com.",
    ),
    "github": AlternativeOption(
        name="GitHub Security Settings",
        official_url="https://github.com/settings/security",
        reason="Official portal for revoking exposed tokens and auditing sessions.",
        tradeoffs="Token rotation requires updating local CLI/CI environments manually.",
    ),
}

_SAFE_AI_ALTERNATIVES: list[AlternativeOption] = [
    AlternativeOption(
        name="Local Open-Weight Model (Offline)",
        official_url="https://ollama.com/",
        reason="Keeps redacted or sensitive prompts on local hardware with zero vendor retention.",
        tradeoffs="Higher local hardware requirements and potentially lower reasoning quality on complex tasks.",
        limitations="Verify model checksums and local host security; no environment is 100% risk-free.",
    ),
    AlternativeOption(
        name="Enterprise Zero-Retention API Tier",
        official_url="https://cyberguard.local/ai-advisor",
        reason="Contractual zero-data-retention terms reduce training and log-exposure risk.",
        tradeoffs="Requires enterprise billing/DPA review and still does not replace pre-prompt redaction.",
        limitations="No AI platform is 100% safe; review current vendor retention addenda.",
    ),
]


def validate_and_filter_citations(
    candidate_citations: Sequence[EvidenceCitation],
    upstream_findings: Sequence[AgentFinding],
    *,
    known_indicator_ids: Sequence[str] = (),
) -> tuple[list[EvidenceCitation], list[str]]:
    """Verify every citation maps to an actual upstream finding or threat indicator ID.

    Any unmatched/hallucinated citation ID is stripped and returned in ``dropped_ids``.
    """
    valid_ids: set[str] = {str(ind_id).strip() for ind_id in known_indicator_ids if ind_id}
    for finding in upstream_findings:
        for ev in finding.evidence_citations:
            valid_ids.add(ev.id.strip())

    verified: list[EvidenceCitation] = []
    dropped: list[str] = []
    seen_ids: set[str] = set()

    for cit in candidate_citations:
        cid = cit.finding_id.strip()
        if not cid or cid not in valid_ids:
            dropped.append(cid or "<empty>")
            continue
        if cid in seen_ids:
            continue
        seen_ids.add(cid)
        verified.append(
            cit.model_copy(
                update={
                    "verified": True,
                    "excerpt": scrub_text(cit.excerpt),
                }
            )
        )
    return verified, dropped


def lookup_safer_alternatives(
    modality: str,
    *,
    claimed_brand_or_topic: str = "",
    findings: Sequence[AgentFinding] = (),
) -> list[AlternativeOption]:
    """Return curated official safer alternatives matched to brand/modality via Recommendation Engine."""
    if modality == "ai_prompt":
        from app.services.recommendations.registry import AI_ALTERNATIVES_REGISTRY

        results = [
            AlternativeOption(
                name=f"{item.platform_name} ({item.tier.title()})",
                official_url=item.official_policy_url,
                reason=(
                    f"Training: {item.training_policy}. Retention: {item.retention_policy}."
                ),
                tradeoffs=(
                    f"Opt-out: {item.opt_out_available}. File handling: {item.file_handling_policy}"
                ),
                limitations=item.limitations,
            )
            for item in AI_ALTERNATIVES_REGISTRY[:3]
        ]
        return results or list(_SAFE_AI_ALTERNATIVES)

    from app.services.recommendations.website_alternatives import (
        recommend_website_alternatives,
    )

    haystack = " ".join(
        [claimed_brand_or_topic] + [f.summary for f in findings]
    ).strip()

    if claimed_brand_or_topic or findings:
        result, _summary = recommend_website_alternatives(
            task_id="exp_alt",
            normalized_url=f"https://{claimed_brand_or_topic.lower().replace(' ', '-')}.example/"
            if claimed_brand_or_topic
            else "https://unverified-link.example/",
            upstream_findings=findings,
            page_title=claimed_brand_or_topic or haystack[:120],
        )
        if result.website_alternatives:
            return [
                AlternativeOption(
                    name=alt.name,
                    official_url=alt.official_url,
                    reason=alt.reputation_summary,
                    tradeoffs=alt.tradeoffs,
                    limitations=alt.https_note,
                )
                for alt in result.website_alternatives[:3]
            ]

    lowered = haystack.lower()
    matched: list[AlternativeOption] = []
    for brand_key, option in _OFFICIAL_WEBSITE_ALTERNATIVES.items():
        if brand_key in lowered:
            matched.append(option)

    if not matched and modality in {"url", "email", "sms"}:
        matched.append(
            AlternativeOption(
                name="Official Bookmark / Direct Entry",
                official_url="about:blank",
                reason="Open the service using a previously saved bookmark or typed official domain.",
                tradeoffs="Takes a few seconds longer than clicking a link, but avoids lookalike redirects.",
            )
        )
    return matched
