"""Service layer for Agent 7: reliability weighting, freshness decay, deduplication, and fallbacks."""

from __future__ import annotations

from collections.abc import Sequence
from datetime import datetime, timezone

from app.agents.threat_intelligence.schemas import (
    NO_MATCH_IS_NOT_SAFE_NOTE,
    FreshnessMeta,
    IndicatorQuery,
    ProviderError,
    SourceHit,
    ThreatIntelOutput,
)
from app.agents.threat_intelligence.tools import (
    CertificateTransparencyAdapter,
    GoogleWebRiskAdapter,
    RdapDnsEnrichmentAdapter,
    StixTaxiiAdapter,
    ThreatProviderAdapter,
    UrlhausAdapter,
    VirusTotalAdapter,
    indicator_sha256,
)
from app.integrations.redis_client import CacheClientProtocol, InMemoryCacheClient

RELIABILITY_WEIGHTS: dict[str, float] = {
    "A": 1.0,
    "B": 0.78,
    "C": 0.55,
}


def compute_freshness_decay(
    observed_at: str | None,
    *,
    stale_after_days: int = 30,
    now: datetime | None = None,
) -> tuple[int | None, bool, float]:
    """Compute (age_days, is_stale, decay_factor) for historical threat-intel hits."""
    if not observed_at:
        return None, False, 0.85

    try:
        dt = datetime.fromisoformat(observed_at.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
    except ValueError:
        return None, False, 0.85

    ref = now or datetime.now(timezone.utc)
    age_days = max(0, (ref - dt).days)
    is_stale = age_days > stale_after_days

    if age_days <= 7:
        decay = 1.0
    elif age_days <= stale_after_days:
        decay = 0.85
    elif age_days <= stale_after_days * 3:
        decay = 0.55
    else:
        decay = 0.30

    return age_days, is_stale, decay


def weight_and_decay_hit(
    hit: SourceHit,
    *,
    stale_after_days: int = 30,
    now: datetime | None = None,
) -> SourceHit:
    age_days, is_stale, decay = compute_freshness_decay(
        hit.freshness.observed_at,
        stale_after_days=stale_after_days,
        now=now,
    )
    rel_weight = RELIABILITY_WEIGHTS.get(hit.reliability_grade, 0.55)
    weighted = round(min(100.0, hit.raw_score * rel_weight * decay), 1)
    updated_freshness = FreshnessMeta(
        observed_at=hit.freshness.observed_at,
        age_days=age_days,
        is_stale=is_stale,
        decay_factor=decay,
        cache_hit=hit.freshness.cache_hit,
        ttl_seconds=hit.freshness.ttl_seconds,
    )
    return hit.model_copy(update={"weighted_score": weighted, "freshness": updated_freshness})


def deduplicate_hits(hits: Sequence[SourceHit]) -> list[SourceHit]:
    """Keep highest-weighted record per (source, verdict, indicator_kind)."""
    best: dict[tuple[str, str, str], SourceHit] = {}
    for hit in hits:
        key = (hit.source.lower(), hit.verdict, hit.indicator_kind)
        current = best.get(key)
        if current is None or hit.weighted_score > current.weighted_score:
            best[key] = hit
    return list(best.values())


def default_threat_adapters(
    *,
    virustotal_api_key: str = "",
    urlhaus_api_key: str = "",
    google_web_risk_api_key: str = "",
) -> list[ThreatProviderAdapter]:
    return [
        UrlhausAdapter(api_key=urlhaus_api_key),
        VirusTotalAdapter(api_key=virustotal_api_key),
        GoogleWebRiskAdapter(api_key=google_web_risk_api_key),
        CertificateTransparencyAdapter(),
        StixTaxiiAdapter(),
        RdapDnsEnrichmentAdapter(),
    ]


class ThreatIntelligenceService:
    """Orchestrates cached threat-intel adapters with weighting, decay, and graceful fallbacks."""

    def __init__(
        self,
        *,
        adapters: Sequence[ThreatProviderAdapter] | None = None,
        cache: CacheClientProtocol | None = None,
    ) -> None:
        self._adapters = list(adapters) if adapters is not None else default_threat_adapters()
        self._cache: CacheClientProtocol = cache or InMemoryCacheClient()

    def query(
        self,
        inp: IndicatorQuery,
        *,
        now: datetime | None = None,
    ) -> ThreatIntelOutput:
        digest = indicator_sha256(inp.indicator)
        raw_hits: list[SourceHit] = []
        errors: list[ProviderError] = []
        enrichment: dict[str, str | int | None] = {}
        unknowns: list[str] = []

        for adapter in self._adapters:
            if inp.kind not in adapter.supported_kinds:
                continue
            if adapter.name == "rdap_dns" and not inp.include_enrichment:
                continue

            result = adapter.lookup(inp, cache=self._cache)
            if result.error is not None:
                errors.append(result.error)
            if result.enrichment:
                enrichment.update(result.enrichment)
            for hit in result.hits:
                raw_hits.append(
                    weight_and_decay_hit(
                        hit,
                        stale_after_days=inp.stale_after_days,
                        now=now,
                    )
                )

        deduped = deduplicate_hits(raw_hits)
        threat_hits = [h for h in deduped if h.verdict in {"malicious", "suspicious"}]
        stale_hits = [h for h in threat_hits if h.freshness.is_stale]
        if stale_hits:
            unknowns.append(
                f"{len(stale_hits)} threat-intel hit(s) are stale (>{inp.stale_after_days} days old)."
            )
        for err in errors:
            unknowns.append(f"{err.source}: {err.code} ({err.message})")

        matched = len(threat_hits) > 0
        if matched:
            peak_weighted = max(h.weighted_score for h in threat_hits)
            conf = 86.0 if not stale_hits and not errors else 68.0
            status = "complete"
            summary = (
                f"Matched {len(threat_hits)} historical threat-intel hit(s) "
                f"(peak weighted score={peak_weighted})."
            )
            risk_signal: float | None = peak_weighted
        else:
            # No match MUST NEVER be interpreted as safe.
            status = "unknown"
            conf = None
            risk_signal = None
            unknowns.append(NO_MATCH_IS_NOT_SAFE_NOTE)
            summary = (
                "No historical threat-intel match found across available sources "
                "(no match != safe)."
            )

        return ThreatIntelOutput(
            status=status,
            indicator_kind=inp.kind,
            indicator_digest=digest,
            matched=matched,
            no_match_is_not_safe=True,
            hits=deduped,
            provider_errors=errors,
            enrichment=enrichment,
            risk_signal=risk_signal,
            confidence=conf,
            unknowns=unknowns,
            limitations=[NO_MATCH_IS_NOT_SAFE_NOTE],
            summary=summary,
        )
