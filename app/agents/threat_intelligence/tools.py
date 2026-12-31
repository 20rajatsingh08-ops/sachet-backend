"""Quota-aware, Redis-cached threat-intel adapters (URLhaus, VT, Web Risk, CT, STIX/TAXII, RDAP/DNS)."""

from __future__ import annotations

import hashlib
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any, Protocol

from app.agents.threat_intelligence.schemas import (
    FreshnessMeta,
    IndicatorKind,
    IndicatorQuery,
    ProviderError,
    ReliabilityGrade,
    SourceHit,
)
from app.agents.url_intelligence.tools import lookup_dns_summary, lookup_rdap_summary
from app.integrations.redis_client import (
    THREAT_INTEL_TTL_S,
    CacheClientProtocol,
    threat_intel_key,
)

# Injectable HTTP getter: (method, url, headers, json_or_params, timeout) -> (status_code, json_body)
HttpCallFn = Callable[[str, str, dict[str, str], dict[str, Any] | None, float], tuple[int, Any]]


@dataclass(frozen=True)
class AdapterResult:
    source: str
    hits: list[SourceHit]
    error: ProviderError | None = None
    enrichment: dict[str, str | int | None] | None = None


class ThreatProviderAdapter(Protocol):
    name: str
    reliability_grade: ReliabilityGrade
    supported_kinds: frozenset[IndicatorKind]

    def lookup(self, query: IndicatorQuery, *, cache: CacheClientProtocol) -> AdapterResult: ...


def indicator_sha256(value: str) -> str:
    return hashlib.sha256(value.strip().lower().encode("utf-8")).hexdigest()[:24]


def _default_http_call(
    method: str,
    url: str,
    headers: dict[str, str],
    payload: dict[str, Any] | None,
    timeout: float,
) -> tuple[int, Any]:
    import httpx

    with httpx.Client(timeout=timeout, follow_redirects=False) as client:
        if method.upper() == "POST":
            resp = client.post(url, headers=headers, json=payload or {})
        else:
            resp = client.get(url, headers=headers, params=payload or {})
        data = resp.json() if "application/json" in resp.headers.get("content-type", "") else {}
        return int(resp.status_code), data


def _cached_adapter_call(
    *,
    source: str,
    query: IndicatorQuery,
    cache: CacheClientProtocol,
    fetch_fn: Callable[[], AdapterResult],
    ttl_seconds: int = THREAT_INTEL_TTL_S,
) -> AdapterResult:
    key = threat_intel_key(source, f"{query.kind}:{query.indicator}")
    cached = cache.get_json(key)
    if isinstance(cached, dict) and "hits" in cached:
        hits = [SourceHit(**h) for h in cached["hits"]]
        marked_hits = [
            h.model_copy(update={"freshness": h.freshness.model_copy(update={"cache_hit": True})})
            for h in hits
        ]
        err = ProviderError(**cached["error"]) if cached.get("error") else None
        return AdapterResult(
            source=source,
            hits=marked_hits,
            error=err,
            enrichment=cached.get("enrichment"),
        )

    result = fetch_fn()
    # Cache successful hits and non-rate-limit negatives only (never cache transient 429s long-term).
    if result.error is None or result.error.code == "missing_api_key":
        cache.set_json(
            key,
            {
                "hits": [h.model_dump() for h in result.hits],
                "error": result.error.model_dump() if result.error else None,
                "enrichment": result.enrichment,
            },
            ttl_seconds=ttl_seconds if result.error is None else 300,
        )
    return result


class UrlhausAdapter:
    """Abuse.ch URLhaus lookup adapter (URL, domain, file hash)."""

    name = "urlhaus"
    reliability_grade: ReliabilityGrade = "A"
    supported_kinds: frozenset[IndicatorKind] = frozenset({"url", "domain", "file_hash"})

    def __init__(self, *, api_key: str = "", http_call: HttpCallFn | None = None) -> None:
        self._api_key = api_key
        self._http = http_call or _default_http_call

    def lookup(self, query: IndicatorQuery, *, cache: CacheClientProtocol) -> AdapterResult:
        def _fetch() -> AdapterResult:
            endpoint_map = {
                "url": ("https://urlhaus-api.abuse.ch/v1/url/", {"url": query.indicator}),
                "domain": ("https://urlhaus-api.abuse.ch/v1/host/", {"host": query.indicator}),
                "file_hash": (
                    "https://urlhaus-api.abuse.ch/v1/payload/",
                    {"sha256_hash": query.indicator},
                ),
            }
            url, body = endpoint_map[query.kind]
            headers = {"Auth-Key": self._api_key} if self._api_key else {}
            try:
                status, data = self._http("POST", url, headers, body, query.timeout_seconds)
            except TimeoutError:
                return AdapterResult(
                    source=self.name,
                    hits=[],
                    error=ProviderError(
                        source=self.name, code="timeout", message="URLhaus timed out.", retryable=True
                    ),
                )
            except Exception as exc:  # noqa: BLE001
                return AdapterResult(
                    source=self.name,
                    hits=[],
                    error=ProviderError(
                        source=self.name,
                        code="unavailable",
                        message=f"URLhaus failed: {type(exc).__name__}",
                        retryable=True,
                    ),
                )

            if status == 429:
                return AdapterResult(
                    source=self.name,
                    hits=[],
                    error=ProviderError(
                        source=self.name,
                        code="rate_limited",
                        message="URLhaus quota/rate limit reached (HTTP 429).",
                        retryable=True,
                    ),
                )
            if status >= 400:
                return AdapterResult(
                    source=self.name,
                    hits=[],
                    error=ProviderError(
                        source=self.name,
                        code="http_error",
                        message=f"URLhaus returned HTTP {status}.",
                        retryable=status >= 500,
                    ),
                )

            matched = str(data.get("query_status", "")).lower() == "ok"
            if not matched:
                return AdapterResult(source=self.name, hits=[])

            observed = str(data.get("date_added") or data.get("firstseen") or "") or None
            return AdapterResult(
                source=self.name,
                hits=[
                    SourceHit(
                        source=self.name,
                        indicator_kind=query.kind,
                        matched=True,
                        verdict="malicious",
                        reliability_grade=self.reliability_grade,
                        raw_score=88.0,
                        freshness=FreshnessMeta(observed_at=observed),
                        details=str(data.get("threat") or "Listed in URLhaus feed."),
                        reference_id=str(data.get("id") or indicator_sha256(query.indicator)[:10]),
                    )
                ],
            )

        return _cached_adapter_call(source=self.name, query=query, cache=cache, fetch_fn=_fetch)


class VirusTotalAdapter:
    """VirusTotal v3 lookup adapter with strict API-key and HTTP 429 quota guards."""

    name = "virustotal"
    reliability_grade: ReliabilityGrade = "A"
    supported_kinds: frozenset[IndicatorKind] = frozenset({"domain", "url", "ip", "file_hash"})

    def __init__(self, *, api_key: str = "", http_call: HttpCallFn | None = None) -> None:
        self._api_key = api_key
        self._http = http_call or _default_http_call

    def lookup(self, query: IndicatorQuery, *, cache: CacheClientProtocol) -> AdapterResult:
        def _fetch() -> AdapterResult:
            if not self._api_key:
                return AdapterResult(
                    source=self.name,
                    hits=[],
                    error=ProviderError(
                        source=self.name,
                        code="missing_api_key",
                        message="VIRUSTOTAL_API_KEY is not configured.",
                    ),
                )

            path_map = {
                "domain": f"domains/{query.indicator}",
                "ip": f"ip_addresses/{query.indicator}",
                "file_hash": f"files/{query.indicator}",
                "url": f"urls/{indicator_sha256(query.indicator)}",
            }
            url = f"https://www.virustotal.com/api/v3/{path_map[query.kind]}"
            try:
                status, data = self._http(
                    "GET", url, {"x-apikey": self._api_key}, None, query.timeout_seconds
                )
            except TimeoutError:
                return AdapterResult(
                    source=self.name,
                    hits=[],
                    error=ProviderError(
                        source=self.name, code="timeout", message="VirusTotal timed out.", retryable=True
                    ),
                )
            except Exception as exc:  # noqa: BLE001
                return AdapterResult(
                    source=self.name,
                    hits=[],
                    error=ProviderError(
                        source=self.name,
                        code="unavailable",
                        message=f"VirusTotal failed: {type(exc).__name__}",
                        retryable=True,
                    ),
                )

            if status == 429:
                return AdapterResult(
                    source=self.name,
                    hits=[],
                    error=ProviderError(
                        source=self.name,
                        code="rate_limited",
                        message="VirusTotal rate limit exceeded (HTTP 429).",
                        retryable=True,
                    ),
                )
            if status == 404:
                return AdapterResult(source=self.name, hits=[])
            if status >= 400:
                return AdapterResult(
                    source=self.name,
                    hits=[],
                    error=ProviderError(
                        source=self.name,
                        code="http_error",
                        message=f"VirusTotal returned HTTP {status}.",
                        retryable=status >= 500,
                    ),
                )

            attrs = (data.get("data") or {}).get("attributes") or {}
            stats = attrs.get("last_analysis_stats") or {}
            malicious = int(stats.get("malicious", 0))
            suspicious = int(stats.get("suspicious", 0))
            if malicious == 0 and suspicious == 0:
                return AdapterResult(source=self.name, hits=[])

            observed = str(attrs.get("last_analysis_date_iso") or "") or None
            verdict = "malicious" if malicious > 0 else "suspicious"
            raw = min(100.0, 55.0 + malicious * 10.0 + suspicious * 5.0)
            return AdapterResult(
                source=self.name,
                hits=[
                    SourceHit(
                        source=self.name,
                        indicator_kind=query.kind,
                        matched=True,
                        verdict=verdict,
                        reliability_grade=self.reliability_grade,
                        raw_score=raw,
                        freshness=FreshnessMeta(observed_at=observed),
                        details=f"VT detections: malicious={malicious}, suspicious={suspicious}.",
                        reference_id=str((data.get("data") or {}).get("id") or indicator_sha256(query.indicator)[:10]),
                    )
                ],
            )

        return _cached_adapter_call(source=self.name, query=query, cache=cache, fetch_fn=_fetch)


class GoogleWebRiskAdapter:
    """Google Web Risk URI lookup adapter."""

    name = "google_web_risk"
    reliability_grade: ReliabilityGrade = "A"
    supported_kinds: frozenset[IndicatorKind] = frozenset({"url"})

    def __init__(self, *, api_key: str = "", http_call: HttpCallFn | None = None) -> None:
        self._api_key = api_key
        self._http = http_call or _default_http_call

    def lookup(self, query: IndicatorQuery, *, cache: CacheClientProtocol) -> AdapterResult:
        def _fetch() -> AdapterResult:
            if not self._api_key:
                return AdapterResult(
                    source=self.name,
                    hits=[],
                    error=ProviderError(
                        source=self.name,
                        code="missing_api_key",
                        message="GOOGLE_WEB_RISK_API_KEY is not configured.",
                    ),
                )
            url = "https://webrisk.googleapis.com/v1/uris:search"
            params = {
                "uri": query.indicator,
                "threatTypes": "MALWARE,SOCIAL_ENGINEERING,UNWANTED_SOFTWARE",
                "key": self._api_key,
            }
            try:
                status, data = self._http("GET", url, {}, params, query.timeout_seconds)
            except Exception as exc:  # noqa: BLE001
                return AdapterResult(
                    source=self.name,
                    hits=[],
                    error=ProviderError(
                        source=self.name,
                        code="unavailable",
                        message=f"Web Risk failed: {type(exc).__name__}",
                        retryable=True,
                    ),
                )

            if status == 429:
                return AdapterResult(
                    source=self.name,
                    hits=[],
                    error=ProviderError(
                        source=self.name,
                        code="rate_limited",
                        message="Google Web Risk rate limit exceeded (HTTP 429).",
                        retryable=True,
                    ),
                )
            if status >= 400:
                return AdapterResult(
                    source=self.name,
                    hits=[],
                    error=ProviderError(
                        source=self.name,
                        code="http_error",
                        message=f"Google Web Risk returned HTTP {status}.",
                    ),
                )

            threat = data.get("threat") or {}
            types = threat.get("threatTypes") or []
            if not types:
                return AdapterResult(source=self.name, hits=[])

            return AdapterResult(
                source=self.name,
                hits=[
                    SourceHit(
                        source=self.name,
                        indicator_kind=query.kind,
                        matched=True,
                        verdict="malicious",
                        reliability_grade=self.reliability_grade,
                        raw_score=92.0,
                        freshness=FreshnessMeta(observed_at=threat.get("expireTime")),
                        details=f"Threat types: {', '.join(str(t) for t in types)}.",
                        reference_id=indicator_sha256(query.indicator)[:10],
                    )
                ],
            )

        return _cached_adapter_call(source=self.name, query=query, cache=cache, fetch_fn=_fetch)


class CertificateTransparencyAdapter:
    """CT log lookup adapter (crt.sh compatible) surfacing recent cert issuance signals."""

    name = "ct_logs"
    reliability_grade: ReliabilityGrade = "B"
    supported_kinds: frozenset[IndicatorKind] = frozenset({"domain"})

    def __init__(self, *, http_call: HttpCallFn | None = None) -> None:
        self._http = http_call or _default_http_call

    def lookup(self, query: IndicatorQuery, *, cache: CacheClientProtocol) -> AdapterResult:
        def _fetch() -> AdapterResult:
            try:
                status, data = self._http(
                    "GET",
                    "https://crt.sh/",
                    {},
                    {"q": query.indicator, "output": "json"},
                    query.timeout_seconds,
                )
            except Exception as exc:  # noqa: BLE001
                return AdapterResult(
                    source=self.name,
                    hits=[],
                    error=ProviderError(
                        source=self.name,
                        code="unavailable",
                        message=f"CT lookup failed: {type(exc).__name__}",
                        retryable=True,
                    ),
                )

            if status == 429:
                return AdapterResult(
                    source=self.name,
                    hits=[],
                    error=ProviderError(
                        source=self.name, code="rate_limited", message="CT log rate limit (429).", retryable=True
                    ),
                )
            if status >= 400 or not isinstance(data, list) or not data:
                return AdapterResult(source=self.name, hits=[])

            newest = data[0]
            return AdapterResult(
                source=self.name,
                hits=[
                    SourceHit(
                        source=self.name,
                        indicator_kind=query.kind,
                        matched=True,
                        verdict="informational",
                        reliability_grade=self.reliability_grade,
                        raw_score=10.0,
                        freshness=FreshnessMeta(observed_at=newest.get("entry_timestamp")),
                        details=f"Found {len(data)} CT log certificate record(s).",
                        reference_id=str(newest.get("id") or "ct"),
                    )
                ],
                enrichment={"ct_cert_count": len(data)},
            )

        return _cached_adapter_call(source=self.name, query=query, cache=cache, fetch_fn=_fetch)


class StixTaxiiAdapter:
    """Reads local/cached STIX 2.1 indicator bundles for zero-cost threat correlation."""

    name = "stix_taxii"
    reliability_grade: ReliabilityGrade = "B"
    supported_kinds: frozenset[IndicatorKind] = frozenset({"domain", "url", "ip", "file_hash"})

    def __init__(self, *, stix_objects: list[dict[str, Any]] | None = None) -> None:
        self._objects = list(stix_objects or [])

    def lookup(self, query: IndicatorQuery, *, cache: CacheClientProtocol) -> AdapterResult:
        def _fetch() -> AdapterResult:
            needle = query.indicator.strip().lower()
            hits: list[SourceHit] = []
            for obj in self._objects:
                if obj.get("type") != "indicator":
                    continue
                pattern = str(obj.get("pattern", "")).lower()
                if needle and needle in pattern:
                    hits.append(
                        SourceHit(
                            source=self.name,
                            indicator_kind=query.kind,
                            matched=True,
                            verdict="malicious",
                            reliability_grade=self.reliability_grade,
                            raw_score=80.0,
                            freshness=FreshnessMeta(observed_at=obj.get("modified") or obj.get("created")),
                            details=str(obj.get("name") or "Matched STIX 2.1 indicator."),
                            reference_id=str(obj.get("id") or "stix"),
                        )
                    )
            return AdapterResult(source=self.name, hits=hits)

        return _cached_adapter_call(source=self.name, query=query, cache=cache, fetch_fn=_fetch)


class RdapDnsEnrichmentAdapter:
    """RDAP + DNS fallback enrichment reusing Agent 1 safe lookup tools."""

    name = "rdap_dns"
    reliability_grade: ReliabilityGrade = "B"
    supported_kinds: frozenset[IndicatorKind] = frozenset({"domain"})

    def lookup(self, query: IndicatorQuery, *, cache: CacheClientProtocol) -> AdapterResult:
        def _fetch() -> AdapterResult:
            dns = lookup_dns_summary(query.indicator, timeout_seconds=query.timeout_seconds)
            rdap = lookup_rdap_summary(query.indicator, timeout_seconds=query.timeout_seconds)
            enrichment: dict[str, str | int | None] = {
                "dns_status": dns.status,
                "rdap_status": rdap.status,
                "domain_age_days": rdap.domain_age_days,
                "registrar": rdap.registrar,
            }
            return AdapterResult(source=self.name, hits=[], enrichment=enrichment)

        return _cached_adapter_call(source=self.name, query=query, cache=cache, fetch_fn=_fetch)
