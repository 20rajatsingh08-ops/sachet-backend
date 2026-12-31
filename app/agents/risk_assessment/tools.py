"""Evidence deduplication, reliability/freshness weighting, and experimental R formula."""

from __future__ import annotations

import re
from collections.abc import Sequence
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

from app.agents.orchestrator.schemas import EvidenceItem
from app.agents.risk_assessment.schemas import (
    FORMULA_WEIGHTS,
    CalibrationMeta,
    ComponentScores,
)

_RELIABILITY_RANK = {"A": 3, "B": 2, "C": 1}
_RELIABILITY_WEIGHT = {"A": 1.0, "B": 0.78, "C": 0.55}
_TRACKING_PARAMS = frozenset({"utm_source", "utm_medium", "utm_campaign", "utm_term", "utm_content", "fbclid", "gclid"})
_URL_RE = re.compile(r"https?://\S+", re.IGNORECASE)
_HASH_RE = re.compile(r"\b[a-fA-F0-9]{32,64}\b")


def canonicalize_indicator_key(text: str) -> str:
    """Canonicalize URLs, hashes, domains, and claim text for deduplication."""
    raw = text.strip().lower()
    if not raw:
        return ""

    # Canonicalize embedded URLs (lowercase host, strip trailing slash & tracking params).
    def _norm_url(match: re.Match[str]) -> str:
        parsed = urlparse(match.group(0))
        host = (parsed.hostname or "").lower().rstrip(".")
        path = (parsed.path or "/").rstrip("/") or "/"
        kept = [
            (k, v)
            for k, v in sorted(parse_qsl(parsed.query, keep_blank_values=False))
            if k.lower() not in _TRACKING_PARAMS
        ]
        return urlunparse((parsed.scheme.lower(), host, path, "", urlencode(kept), ""))

    canonical = _URL_RE.sub(_norm_url, raw)
    canonical = _HASH_RE.sub(lambda m: m.group(0).lower(), canonical)
    canonical = re.sub(r"\s+", " ", canonical).strip()
    return canonical


def deduplicate_evidence_items(items: Sequence[EvidenceItem]) -> tuple[list[EvidenceItem], int]:
    """Suppress duplicate evidence items across agents, keeping highest reliability grade."""
    best: dict[tuple[str, str, str], EvidenceItem] = {}
    dropped = 0

    for item in items:
        label_key = canonicalize_indicator_key(item.label)
        detail_key = canonicalize_indicator_key(item.detail)
        # Key combines canonical label + severity + first URL/hash/prefix so cross-agent dupes collapse.
        url_match = _URL_RE.search(detail_key)
        hash_match = _HASH_RE.search(detail_key)
        anchor = url_match.group(0) if url_match else (hash_match.group(0) if hash_match else "")
        key = (label_key, item.severity, anchor)

        existing = best.get(key)
        if existing is None:
            best[key] = item
            continue

        dropped += 1
        if _RELIABILITY_RANK.get(item.reliability, 0) > _RELIABILITY_RANK.get(existing.reliability, 0):
            best[key] = item

    return list(best.values()), dropped


def adjust_evidence_score(
    base_score: float,
    *,
    reliability_grade: str = "B",
    age_days: int | None = None,
    stale_after_days: int = 30,
) -> float:
    """Adjust a raw signal score (0..100) by source reliability and freshness decay."""
    rel = _RELIABILITY_WEIGHT.get(reliability_grade.upper(), 0.55)
    if age_days is None:
        freshness = 0.85
    elif age_days <= 7:
        freshness = 1.0
    elif age_days <= stale_after_days:
        freshness = 0.85
    elif age_days <= stale_after_days * 3:
        freshness = 0.55
    else:
        freshness = 0.30
    return round(min(100.0, max(0.0, base_score * rel * freshness)), 2)


def compute_experimental_risk(
    components: ComponentScores,
) -> tuple[float | None, CalibrationMeta]:
    """Compute R = 0.30T + 0.25B + 0.20I + 0.15C + 0.10S (uncalibrated hypothesis).

    When only a subset of components is available, re-normalizes over present weights
    instead of zero-filling missing agents (preventing unknown data from looking 'safe').
    """
    values = components.as_dict()
    weighted_sum = 0.0
    active_weight_sum = 0.0

    for key, weight in FORMULA_WEIGHTS.items():
        val = values.get(key)
        if val is not None:
            weighted_sum += weight * float(val)
            active_weight_sum += weight

    meta = CalibrationMeta(
        active_weight_sum=round(active_weight_sum, 4),
        status="uncalibrated_hypothesis",
        benchmark_validated=False,
    )
    if active_weight_sum == 0.0:
        return None, meta

    score = round(min(100.0, max(0.0, weighted_sum / active_weight_sum)), 2)
    return score, meta
