"""Website Alternative Recommendation Workflow (7-step deterministic + evidence-backed)."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass

from app.agents.orchestrator.schemas import AgentFinding
from app.agents.threat_intelligence.schemas import ThreatIntelOutput
from app.agents.url_intelligence.schemas import UrlFindingOutput
from app.core.logging import scrub_text
from app.services.recommendations.registry import (
    AI_ALTERNATIVES_REGISTRY,
    REGISTRY_LAST_REVIEWED_AT,
    WEBSITE_ALTERNATIVES_REGISTRY,
)
from app.services.recommendations.schemas import (
    HTTPS_NOT_TRUST_NOTE,
    NO_100_SAFE_AI_NOTE,
    AlternativeEvidence,
    RecommendationResult,
    WebsiteAlternativeOption,
    WebsitePurposeCategory,
)
from app.services.recommendations.tools import (
    enforce_recommendation_guardrails,
    filter_verified_ai_alternatives,
    filter_verified_website_alternatives,
)

_PURPOSE_KEYWORDS: dict[WebsitePurposeCategory, tuple[str, ...]] = {
    "banking": (
        "bank",
        "chase",
        "wells",
        "paypal",
        "stripe",
        "upi",
        "wire",
        "invoice",
        "payment",
        "billing",
    ),
    "cloud_storage": (
        "drive",
        "dropbox",
        "onedrive",
        "icloud",
        "storage",
        "share-file",
        "cloudbox",
    ),
    "code_hosting": (
        "github",
        "githbu",
        "gitlab",
        "bitbucket",
        "repo",
        "git",
        "commit",
    ),
    "email": (
        "mail",
        "webmail",
        "gmail",
        "outlook",
        "proton",
        "inbox",
        "smtp",
    ),
    "ai_chat": (
        "chatgpt",
        "openai",
        "claude",
        "gemini",
        "copilot",
        "llm",
        "ai-chat",
        "prompt",
    ),
    "productivity": (
        "microsoft",
        "micros0ft",
        "office365",
        "workspace",
        "notion",
        "docs",
        "calendar",
    ),
    "security_tool": (
        "bitwarden",
        "1password",
        "vault",
        "password-manager",
        "cisa",
        "antivirus",
    ),
}


@dataclass(frozen=True)
class WebsiteComparisonSummary:
    target_url: str
    purpose: WebsitePurposeCategory
    suspicious_indicator_count: int
    threat_intel_matched: bool
    uses_https: bool
    https_alone_is_not_proof: bool
    side_by_side_notes: tuple[str, ...]


def classify_website_purpose(
    normalized_url: str,
    *,
    page_title: str = "",
    findings: Sequence[AgentFinding] = (),
) -> WebsitePurposeCategory:
    """Deterministic purpose classifier returning general_unknown when ambiguous."""
    haystack = " ".join(
        [normalized_url.lower(), page_title.lower()] + [f.summary.lower() for f in findings]
    )
    scores: dict[WebsitePurposeCategory, int] = {}
    for category, keywords in _PURPOSE_KEYWORDS.items():
        hits = sum(1 for kw in keywords if kw in haystack)
        if hits > 0:
            scores[category] = hits

    if not scores:
        return "general_unknown"

    best_cat = max(scores, key=lambda c: scores[c])
    return best_cat


def _rank_alternatives(
    options: Sequence[WebsiteAlternativeOption],
    *,
    normalized_url: str,
    page_title: str = "",
) -> list[WebsiteAlternativeOption]:
    haystack = f"{normalized_url} {page_title}".lower()

    def _score(opt: WebsiteAlternativeOption) -> tuple[int, int]:
        # Prefer brand-relevant official portal when a specific brand is mimicked.
        brand_token = opt.name.lower().split()[0]
        brand_match = 1 if brand_token in haystack or brand_token[:4] in haystack else 0
        evidence_count = len(opt.evidence)
        return (brand_match, evidence_count)

    return sorted(options, key=_score, reverse=True)


def recommend_website_alternatives(
    *,
    task_id: str,
    normalized_url: str,
    url_output: UrlFindingOutput | None = None,
    threat_output: ThreatIntelOutput | None = None,
    upstream_findings: Sequence[AgentFinding] = (),
    page_title: str = "",
) -> tuple[RecommendationResult, WebsiteComparisonSummary]:
    """Execute the 7-step Website Alternative Recommendation Workflow."""
    safe_url = scrub_text(normalized_url.strip())

    # Step 1 & 2: Classify website purpose deterministically (fallback -> general_unknown).
    category = classify_website_purpose(
        safe_url,
        page_title=page_title,
        findings=upstream_findings,
    )

    # Step 3 & 4: Combine suspicious indicators, reputation hits, and HTTPS caveat.
    uses_https = (
        url_output.behavior.uses_https
        if url_output is not None
        else safe_url.lower().startswith("https://")
    )
    suspicious_count = len(url_output.evidence_citations) if url_output is not None else 0
    for f in upstream_findings:
        if f.agent_code == "AG-02":
            suspicious_count += len(f.evidence_citations)

    threat_matched = bool(threat_output and threat_output.matched) or any(
        f.agent_code == "AG-11" and f.status == "complete" and (f.risk_signal or 0) >= 50
        for f in upstream_findings
    )

    unknowns: list[str] = []
    limitations: list[str] = [HTTPS_NOT_TRUST_NOTE, NO_100_SAFE_AI_NOTE]
    citations: list[AlternativeEvidence] = []

    if url_output is not None:
        unknowns.extend(u for u in url_output.unknowns if u not in unknowns)
    if threat_output is not None:
        unknowns.extend(u for u in threat_output.unknowns if u not in unknowns)
    for f in upstream_findings:
        for u in f.unknowns:
            if u not in unknowns:
                unknowns.append(u)

    if uses_https and not threat_matched and suspicious_count == 0:
        unknowns.append(
            "HTTPS is present without corroborating trust evidence; HTTPS alone never proves safety."
        )
    elif uses_https and (suspicious_count > 0 or threat_matched):
        unknowns.append(
            "Target uses HTTPS despite suspicious/malicious indicators — transport encryption does not imply legitimacy."
        )

    # Step 5, 6 & 7: Select verified alternatives (never guess unrelated sites for general_unknown).
    if category == "general_unknown":
        unknowns.append(
            "Website purpose could not be reliably determined; returning no guessed alternative sites."
        )
        web_alts: list[WebsiteAlternativeOption] = []
        ai_alts = []
    elif category == "ai_chat":
        web_alts = []
        ai_alts = filter_verified_ai_alternatives(AI_ALTERNATIVES_REGISTRY)
    else:
        raw_opts = WEBSITE_ALTERNATIVES_REGISTRY.get(category, ())
        verified_opts = filter_verified_website_alternatives(raw_opts)
        web_alts = _rank_alternatives(
            verified_opts,
            normalized_url=safe_url,
            page_title=page_title,
        )
        ai_alts = []

    for alt in web_alts:
        citations.extend(alt.evidence)
    for ai_alt in ai_alts:
        citations.append(
            AlternativeEvidence(
                source_name=ai_alt.platform_name,
                source_url=ai_alt.official_policy_url,
                retrieved_at=ai_alt.retrieved_at or REGISTRY_LAST_REVIEWED_AT,
                verified=True,
                limitations=ai_alt.limitations,
            )
        )

    comparison = WebsiteComparisonSummary(
        target_url=safe_url,
        purpose=category,
        suspicious_indicator_count=suspicious_count,
        threat_intel_matched=threat_matched,
        uses_https=uses_https,
        https_alone_is_not_proof=True,
        side_by_side_notes=(
            f"Target indicators: {suspicious_count}, threat_intel_matched={threat_matched}, uses_https={uses_https}.",
            f"Purpose classified as '{category}' (verified alternatives returned: {len(web_alts) + len(ai_alts)}).",
            "No alternative is guaranteed risk-free; always verify exact domain spelling.",
        ),
    )

    result = RecommendationResult(
        task_id=task_id,
        category=category,
        website_alternatives=web_alts,
        ai_alternatives=ai_alts,
        unknowns=unknowns,
        limitations=limitations,
        evidence_citations=citations,
        redacted_handoff_ready=False,
        https_alone_is_not_trust_proof=True,
        no_ai_platform_is_100_percent_safe=True,
    )
    enforce_recommendation_guardrails(result)
    return result, comparison
