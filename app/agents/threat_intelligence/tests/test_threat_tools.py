"""Mocked unit tests for Agent 7 (Threat Intelligence) adapters, caching, decay, and guardrails."""

from __future__ import annotations

import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[4]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


def test_hits_caching_and_deduplication() -> None:
    pytest.importorskip("pydantic")
    from app.agents.threat_intelligence import (
        CertificateTransparencyAdapter,
        GoogleWebRiskAdapter,
        IndicatorQuery,
        StixTaxiiAdapter,
        ThreatIntelligenceService,
        UrlhausAdapter,
        VirusTotalAdapter,
    )
    from app.integrations.redis_client import InMemoryCacheClient

    call_counts = {"urlhaus": 0, "vt": 0, "webrisk": 0, "ct": 0}
    now = datetime(2026, 12, 27, 12, 0, tzinfo=timezone.utc)
    recent_iso = (now - timedelta(days=2)).isoformat()

    def urlhaus_http(method, url, headers, body, timeout):  # type: ignore[no-untyped-def]
        _ = (method, url, headers, body, timeout)
        call_counts["urlhaus"] += 1
        return 200, {"query_status": "ok", "threat": "malware_download", "date_added": recent_iso, "id": "uh-1"}

    def vt_http(method, url, headers, body, timeout):  # type: ignore[no-untyped-def]
        _ = (method, url, headers, body, timeout)
        call_counts["vt"] += 1
        return 200, {
            "data": {
                "id": "vt-1",
                "attributes": {
                    "last_analysis_stats": {"malicious": 4, "suspicious": 1},
                    "last_analysis_date_iso": recent_iso,
                },
            }
        }

    def webrisk_http(method, url, headers, params, timeout):  # type: ignore[no-untyped-def]
        _ = (method, url, headers, params, timeout)
        call_counts["webrisk"] += 1
        return 200, {"threat": {"threatTypes": ["SOCIAL_ENGINEERING"], "expireTime": recent_iso}}

    def ct_http(method, url, headers, params, timeout):  # type: ignore[no-untyped-def]
        _ = (method, url, headers, params, timeout)
        call_counts["ct"] += 1
        return 200, [{"id": "ct-1", "entry_timestamp": recent_iso}]

    cache = InMemoryCacheClient()
    svc = ThreatIntelligenceService(
        adapters=[
            UrlhausAdapter(http_call=urlhaus_http),
            VirusTotalAdapter(api_key="vt-test-key", http_call=vt_http),
            GoogleWebRiskAdapter(api_key="wr-test-key", http_call=webrisk_http),
            CertificateTransparencyAdapter(http_call=ct_http),
            StixTaxiiAdapter(
                stix_objects=[
                    {
                        "type": "indicator",
                        "id": "indicator--1",
                        "name": "Phishing host",
                        "pattern": "[url:value = 'https://evil.example/drop']",
                        "modified": recent_iso,
                    }
                ]
            ),
        ],
        cache=cache,
    )

    query = IndicatorQuery(
        indicator="https://evil.example/drop",
        kind="url",
        include_enrichment=False,
    )
    first = svc.query(query, now=now)
    assert first.matched is True
    assert first.no_match_is_not_safe is True
    assert first.status == "complete"
    assert len(first.hits) == 4  # urlhaus, vt, webrisk, stix (ct is domain-only)
    assert first.risk_signal is not None and first.risk_signal >= 85.0
    assert all(not h.freshness.cache_hit for h in first.hits)

    # Second query hits Redis cache (zero extra HTTP calls).
    second = svc.query(query, now=now)
    assert call_counts["urlhaus"] == 1
    assert call_counts["vt"] == 1
    assert call_counts["webrisk"] == 1
    assert all(h.freshness.cache_hit for h in second.hits)

    # Confirm raw URL never appears in Redis cache keys.
    assert all("evil.example" not in k for k in cache._store.keys())  # noqa: SLF001


def test_rate_limit_429_missing_keys_and_no_match_is_not_safe() -> None:
    pytest.importorskip("pydantic")
    from app.agents.threat_intelligence import (
        NO_MATCH_IS_NOT_SAFE_NOTE,
        GoogleWebRiskAdapter,
        IndicatorQuery,
        ThreatIntelligenceService,
        UrlhausAdapter,
        VirusTotalAdapter,
    )
    from app.integrations.redis_client import InMemoryCacheClient

    def rate_limited_http(method, url, headers, body, timeout):  # type: ignore[no-untyped-def]
        _ = (method, url, headers, body, timeout)
        return 429, {}

    cache = InMemoryCacheClient()
    svc = ThreatIntelligenceService(
        adapters=[
            UrlhausAdapter(http_call=rate_limited_http),
            VirusTotalAdapter(api_key=""),  # missing API key
            GoogleWebRiskAdapter(api_key=""),  # missing API key
        ],
        cache=cache,
    )
    out = svc.query(
        IndicatorQuery(
            indicator="https://unknown.example/",
            kind="url",
            include_enrichment=False,
        )
    )
    assert out.matched is False
    assert out.no_match_is_not_safe is True
    assert out.status == "unknown"
    assert out.risk_signal is None
    assert out.confidence is None
    assert NO_MATCH_IS_NOT_SAFE_NOTE in out.unknowns
    codes = {e.source: e.code for e in out.provider_errors}
    assert codes["urlhaus"] == "rate_limited"
    assert codes["virustotal"] == "missing_api_key"
    assert codes["google_web_risk"] == "missing_api_key"


def test_stale_records_decay_and_weight_calculation() -> None:
    pytest.importorskip("pydantic")
    from app.agents.threat_intelligence import (
        IndicatorQuery,
        ThreatIntelligenceService,
        UrlhausAdapter,
    )

    now = datetime(2026, 12, 27, 12, 0, tzinfo=timezone.utc)
    stale_iso = (now - timedelta(days=150)).isoformat()

    def stale_http(method, url, headers, body, timeout):  # type: ignore[no-untyped-def]
        _ = (method, url, headers, body, timeout)
        return 200, {"query_status": "ok", "threat": "old_campaign", "date_added": stale_iso, "id": "old-1"}

    svc = ThreatIntelligenceService(adapters=[UrlhausAdapter(http_call=stale_http)])
    out = svc.query(
        IndicatorQuery(
            indicator="https://old.example/",
            kind="url",
            stale_after_days=30,
            include_enrichment=False,
        ),
        now=now,
    )
    assert out.matched is True
    hit = out.hits[0]
    assert hit.freshness.is_stale is True
    assert hit.freshness.age_days == 150
    assert hit.freshness.decay_factor < 0.5
    assert hit.weighted_score < hit.raw_score
    assert any("stale" in u.lower() for u in out.unknowns)
    assert out.confidence is not None and out.confidence < 80.0
