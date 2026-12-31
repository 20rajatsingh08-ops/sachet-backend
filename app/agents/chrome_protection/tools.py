"""Low-latency fast-path URL checker and strict privacy filter for Chrome Protection."""

from __future__ import annotations

import hashlib
from collections.abc import Mapping
from datetime import datetime, timezone
from typing import Any

from app.agents.chrome_protection.schemas import (
    CHROME_PRIVACY_NOTICE,
    ExtensionUrlCheckResponse,
)
from app.agents.identity_protection.tools import compare_against_allowlist
from app.agents.threat_intelligence.schemas import IndicatorQuery
from app.agents.threat_intelligence.service import ThreatIntelligenceService
from app.agents.url_intelligence.tools import (
    normalize_url_safe,
    validate_target_ssrf_safe,
)
from app.integrations.redis_client import CacheClientProtocol
from app.integrations.safe_fetcher import UnsafeTargetError

EXTENSION_URL_CACHE_TTL_S = 300

FORBIDDEN_PAYLOAD_KEYS: frozenset[str] = frozenset(
    {
        "password",
        "passwords",
        "form_values",
        "form_data",
        "formdata",
        "keystrokes",
        "cookies",
        "page_html",
        "raw_dom",
        "dom_snapshot",
    }
)


class PrivacyBoundaryError(ValueError):
    """Raised when an extension payload attempts to send passwords, form values, or HTML."""


def extension_cache_key(normalized_url: str) -> str:
    digest = hashlib.sha256(normalized_url.strip().lower().encode("utf-8")).hexdigest()[:32]
    return f"cg:ext:url:{digest}"


def sanitize_extension_payload(
    payload: Mapping[str, Any],
    *,
    strict_reject: bool = True,
) -> tuple[dict[str, Any], list[str]]:
    """Reject or strip forbidden password/form-value/HTML fields before processing or logging."""
    found_forbidden = [
        key for key in payload.keys() if str(key).strip().lower() in FORBIDDEN_PAYLOAD_KEYS
    ]
    if found_forbidden and strict_reject:
        raise PrivacyBoundaryError(
            f"Disallowed extension payload fields rejected: {', '.join(sorted(found_forbidden))}"
        )
    cleaned = {
        k: v
        for k, v in payload.items()
        if str(k).strip().lower() not in FORBIDDEN_PAYLOAD_KEYS
    }
    return cleaned, sorted(found_forbidden)


def fast_check_url(
    raw_url: str,
    *,
    cache: CacheClientProtocol | None = None,
    threat_intel: ThreatIntelligenceService | None = None,
    check_intel: bool = True,
) -> ExtensionUrlCheckResponse:
    """Sub-second fast-path URL check: normalize -> Redis cache -> SSRF -> lookalike -> cached intel."""
    try:
        info = normalize_url_safe(raw_url)
    except UnsafeTargetError as exc:
        return ExtensionUrlCheckResponse(
            normalized_url="[INVALID_OR_BLOCKED_URL]",
            risk_level="unknown",
            confidence=None,
            warning_type="ssrf_blocked",
            reason=f"URL rejected by safety normalizer: {exc}",
            unknowns=["Invalid or unsupported URL scheme."],
            cached=False,
        )

    cache_key = extension_cache_key(info.normalized_url)
    if cache is not None:
        cached_val = cache.get_json(cache_key)
        if isinstance(cached_val, dict):
            cached_val["cached"] = True
            cached_val["checked_at"] = datetime.now(timezone.utc).isoformat()
            return ExtensionUrlCheckResponse(**cached_val)

    # Fast SSRF check without blocking on remote DNS if host is literal/internal.
    try:
        validate_target_ssrf_safe(info.normalized_url, resolve_dns=False)
    except UnsafeTargetError as exc:
        return ExtensionUrlCheckResponse(
            normalized_url=info.normalized_url,
            risk_level="unknown",
            confidence=None,
            warning_type="ssrf_blocked",
            reason=f"Internal or metadata host blocked: {exc}",
            unknowns=["Private/local URLs are never probed externally."],
            cached=False,
        )

    # Lookalike / homoglyph / typosquat / TLD-swap check (reusing Agent 3).
    sim_matches = compare_against_allowlist(info.ascii_hostname)
    top_sim = next((m for m in sim_matches if m.match_kind != "exact_match"), None)
    if top_sim is not None and top_sim.match_kind in {"homoglyph", "typosquat", "tld_swap"}:
        resp = ExtensionUrlCheckResponse(
            normalized_url=info.normalized_url,
            risk_level="critical" if top_sim.match_kind == "homoglyph" else "high",
            confidence=90.0 if top_sim.match_kind == "homoglyph" else 82.0,
            warning_type="lookalike",
            reason=(
                f"Hostname '{info.ascii_hostname}' closely mimics '{top_sim.claimed_domain}' "
                f"({top_sim.match_kind})."
            ),
            lookalike_target=top_sim.claimed_domain,
            unknowns=[],
            cached=False,
            limitations=[CHROME_PRIVACY_NOTICE, "HTTPS alone does not prove trustworthiness."],
        )
        if cache is not None:
            cache.set_json(cache_key, resp.model_dump(), ttl_seconds=EXTENSION_URL_CACHE_TTL_S)
        return resp

    # Quick cached threat-intel lookup (reusing Agent 7).
    if check_intel and threat_intel is not None:
        intel = threat_intel.query(
            IndicatorQuery(
                indicator=info.normalized_url,
                kind="url",
                include_enrichment=False,
            )
        )
        if intel.matched:
            resp = ExtensionUrlCheckResponse(
                normalized_url=info.normalized_url,
                risk_level="critical" if (intel.risk_signal or 0) >= 80 else "high",
                confidence=intel.confidence,
                warning_type="phishing_intel",
                reason=intel.summary,
                unknowns=intel.unknowns,
                cached=False,
            )
            if cache is not None:
                cache.set_json(cache_key, resp.model_dump(), ttl_seconds=EXTENSION_URL_CACHE_TTL_S)
            return resp

    resp = ExtensionUrlCheckResponse(
        normalized_url=info.normalized_url,
        risk_level="unknown",
        confidence=None,
        warning_type="none",
        reason="No local lookalike or cached threat-intel match (no match != safe).",
        unknowns=["Absence of a fast-path match does not guarantee safety."],
        cached=False,
    )
    if cache is not None:
        cache.set_json(cache_key, resp.model_dump(), ttl_seconds=EXTENSION_URL_CACHE_TTL_S)
    return resp
