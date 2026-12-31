"""Allowlist verifier and safety rule checker for Recommendation Engine."""

from __future__ import annotations

import ipaddress
from collections.abc import Sequence
from urllib.parse import urlparse

from app.services.recommendations.registry import OFFICIAL_RECOMMENDATION_DOMAINS
from app.services.recommendations.schemas import (
    AiAlternativeOption,
    RecommendationResult,
    WebsiteAlternativeOption,
)


class AllowlistViolationError(ValueError):
    """Raised when a recommended URL is unverified, non-HTTPS, or outside the allowlist."""


class RecommendationRuleError(ValueError):
    """Raised when mandatory trust/safety rules are violated."""


def verify_official_url(
    raw_url: str,
    *,
    allowlist: frozenset[str] = OFFICIAL_RECOMMENDATION_DOMAINS,
) -> str:
    """Verify URL uses HTTPS, has no '@' userinfo/punycode/IP, and matches allowlisted host."""
    candidate = raw_url.strip()
    parsed = urlparse(candidate)
    if parsed.scheme.lower() != "https":
        raise AllowlistViolationError(f"Recommended URL must use https:// ({candidate})")
    if "@" in parsed.netloc:
        raise AllowlistViolationError("Recommended URL must not contain '@' userinfo.")

    host = (parsed.hostname or "").lower().rstrip(".")
    if not host or "xn--" in host:
        raise AllowlistViolationError(f"Invalid or punycode hostname rejected: '{host}'")

    try:
        ipaddress.ip_address(host)
        raise AllowlistViolationError(f"Raw IP literal rejected in recommendation: '{host}'")
    except ValueError:
        pass

    if host not in allowlist:
        raise AllowlistViolationError(f"Domain '{host}' is not in OFFICIAL_RECOMMENDATION_DOMAINS.")
    return candidate


def filter_verified_website_alternatives(
    options: Sequence[WebsiteAlternativeOption],
    *,
    allowlist: frozenset[str] = OFFICIAL_RECOMMENDATION_DOMAINS,
) -> list[WebsiteAlternativeOption]:
    verified: list[WebsiteAlternativeOption] = []
    for opt in options:
        try:
            verify_official_url(opt.official_url, allowlist=allowlist)
            verified.append(opt)
        except AllowlistViolationError:
            continue
    return verified


def filter_verified_ai_alternatives(
    options: Sequence[AiAlternativeOption],
    *,
    allowlist: frozenset[str] = OFFICIAL_RECOMMENDATION_DOMAINS,
) -> list[AiAlternativeOption]:
    verified: list[AiAlternativeOption] = []
    for opt in options:
        try:
            verify_official_url(opt.official_policy_url, allowlist=allowlist)
            verified.append(opt)
        except AllowlistViolationError:
            continue
    return verified


def enforce_recommendation_guardrails(
    result: RecommendationResult,
    *,
    allowlist: frozenset[str] = OFFICIAL_RECOMMENDATION_DOMAINS,
) -> RecommendationResult:
    """Enforce https_alone_is_not_trust_proof, no_ai_platform_is_100_percent_safe, and URLs."""
    if result.https_alone_is_not_trust_proof is not True:
        raise RecommendationRuleError("https_alone_is_not_trust_proof must remain True.")
    if result.no_ai_platform_is_100_percent_safe is not True:
        raise RecommendationRuleError("no_ai_platform_is_100_percent_safe must remain True.")

    for web_opt in result.website_alternatives:
        verify_official_url(web_opt.official_url, allowlist=allowlist)
        if "100% safe" in web_opt.reputation_summary.lower():
            raise RecommendationRuleError("Website recommendation cannot claim 100% safety.")

    for ai_opt in result.ai_alternatives:
        if ai_opt.never_100_percent_safe is not True:
            raise RecommendationRuleError("AiAlternativeOption.never_100_percent_safe must be True.")
        verify_official_url(ai_opt.official_policy_url, allowlist=allowlist)

    return result
