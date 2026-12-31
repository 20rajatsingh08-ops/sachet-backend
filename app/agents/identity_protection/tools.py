"""Mismatch detectors, lookalike similarity scoring, DNS/RDAP checks, and anonymity guard."""

from __future__ import annotations

import re
from collections.abc import Mapping

from app.agents.identity_protection.schemas import (
    ANONYMITY_REFUSAL_NOTE,
    DomainVerificationMeta,
    HeaderMismatch,
    IdentityCheckInput,
    SimilarityMatch,
)
from app.agents.url_intelligence.tools import lookup_dns_summary, lookup_rdap_summary

DEFAULT_BRAND_ALLOWLIST: dict[str, str] = {
    "microsoft": "microsoft.com",
    "google": "google.com",
    "apple": "apple.com",
    "paypal": "paypal.com",
    "amazon": "amazon.com",
    "github": "github.com",
    "stripe": "stripe.com",
    "chase": "chase.com",
}

_FREE_MAIL_DOMAINS = frozenset(
    {"gmail.com", "yahoo.com", "outlook.com", "hotmail.com", "proton.me", "protonmail.com", "icloud.com"}
)

_CONFUSABLES_MAP = str.maketrans(
    {
        "\u0430": "a",  # Cyrillic а
        "\u0435": "e",  # Cyrillic е
        "\u043e": "o",  # Cyrillic о
        "\u0440": "p",  # Cyrillic р
        "\u0441": "c",  # Cyrillic с
        "\u0445": "x",  # Cyrillic х
        "\u0443": "y",  # Cyrillic у
        "\u0456": "i",  # Cyrillic і
        "\u03bf": "o",  # Greek omicron
        "\u03b1": "a",  # Greek alpha
        "0": "o",
        "1": "l",
        "3": "e",
        "5": "s",
    }
)

_DEANON_PATTERNS = re.compile(
    r"\b(?:deanonymize|dox|unmask anonymous|find real identity|real name of anonymous|"
    r"who is behind this anonymous)\b",
    re.IGNORECASE,
)


def normalize_confusables(domain_or_label: str) -> tuple[str, bool]:
    """Fold Unicode/digit homoglyphs to ASCII skeleton; returns (folded, had_confusable)."""
    lowered = domain_or_label.strip().lower().rstrip(".")
    folded = lowered.translate(_CONFUSABLES_MAP)
    folded = folded.replace("rn", "m").replace("vv", "w")
    return folded, (folded != lowered)


def levenshtein_distance(a: str, b: str) -> int:
    if a == b:
        return 0
    if not a:
        return len(b)
    if not b:
        return len(a)
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, start=1):
        curr = [i]
        for j, cb in enumerate(b, start=1):
            cost = 0 if ca == cb else 1
            curr.append(min(curr[j - 1] + 1, prev[j] + 1, prev[j - 1] + cost))
        prev = curr
    return prev[-1]


def jaro_winkler_similarity(s1: str, s2: str) -> float:
    """Compute Jaro-Winkler similarity in [0.0, 1.0]."""
    if s1 == s2:
        return 1.0
    len1, len2 = len(s1), len(s2)
    if len1 == 0 or len2 == 0:
        return 0.0

    match_distance = max(0, max(len1, len2) // 2 - 1)
    s1_matches = [False] * len1
    s2_matches = [False] * len2
    matches = 0
    transpositions = 0

    for i in range(len1):
        start = max(0, i - match_distance)
        end = min(i + match_distance + 1, len2)
        for j in range(start, end):
            if s2_matches[j] or s1[i] != s2[j]:
                continue
            s1_matches[i] = True
            s2_matches[j] = True
            matches += 1
            break

    if matches == 0:
        return 0.0

    k = 0
    for i in range(len1):
        if not s1_matches[i]:
            continue
        while not s2_matches[k]:
            k += 1
        if s1[i] != s2[k]:
            transpositions += 1
        k += 1

    jaro = (matches / len1 + matches / len2 + (matches - transpositions / 2) / matches) / 3.0
    prefix = 0
    for i in range(min(4, len1, len2)):
        if s1[i] == s2[i]:
            prefix += 1
        else:
            break
    return round(min(1.0, jaro + prefix * 0.1 * (1.0 - jaro)), 4)


def _split_domain(domain: str) -> tuple[str, str]:
    clean = domain.strip().lower().rstrip(".")
    parts = [p for p in clean.split(".") if p]
    if len(parts) >= 2:
        return parts[-2], parts[-1]
    return clean, ""


def extract_domain_from_email(email: str) -> str:
    if "@" not in email:
        return ""
    return email.split("@")[-1].strip().strip(">'\"").lower().rstrip(".")


def check_anonymity_guard(inp: IdentityCheckInput) -> str | None:
    """Refuse requests attempting to identify/deanonymize anonymous individuals."""
    if inp.deanonymization_requested:
        return ANONYMITY_REFUSAL_NOTE
    combined = f"{inp.claimed_org} {inp.display_name}"
    if _DEANON_PATTERNS.search(combined):
        return ANONYMITY_REFUSAL_NOTE
    return None


def compare_against_allowlist(
    observed_domain: str,
    *,
    allowlist: Mapping[str, str] | None = None,
) -> list[SimilarityMatch]:
    """Compare observed domain against official brand/org allowlist."""
    obs = observed_domain.strip().lower().rstrip(".")
    if not obs:
        return []

    brands = dict(DEFAULT_BRAND_ALLOWLIST)
    if allowlist:
        brands.update({k.lower(): v.lower() for k, v in allowlist.items()})

    obs_label, obs_tld = _split_domain(obs)
    folded_label, had_confusable = normalize_confusables(obs_label)
    folded_full = f"{folded_label}.{obs_tld}" if obs_tld else folded_label
    matches: list[SimilarityMatch] = []

    for official_domain in dict.fromkeys(brands.values()):
        off = official_domain.lower().rstrip(".")
        off_label, off_tld = _split_domain(off)

        if obs == off or obs.endswith(f".{off}"):
            matches.append(
                SimilarityMatch(
                    claimed_domain=off,
                    observed_domain=obs,
                    normalized_observed=folded_full,
                    levenshtein_distance=0,
                    jaro_winkler_similarity=1.0,
                    match_kind="exact_match",
                )
            )
            continue

        dist = levenshtein_distance(folded_label, off_label)
        jw = jaro_winkler_similarity(folded_label, off_label)
        tld_swap = (folded_label == off_label and obs_tld != off_tld)

        if tld_swap and had_confusable:
            kind = "homoglyph"
        elif tld_swap:
            kind = "tld_swap"
        elif had_confusable and dist == 0:
            kind = "homoglyph"
        elif (0 < dist <= 2 and len(off_label) >= 4) or jw >= 0.88:
            kind = "typosquat"
        elif jw >= 0.72:
            kind = "low_similarity"
        else:
            continue

        matches.append(
            SimilarityMatch(
                claimed_domain=off,
                observed_domain=obs,
                normalized_observed=folded_full,
                levenshtein_distance=dist,
                jaro_winkler_similarity=jw,
                tld_swap=tld_swap,
                homoglyph_detected=(had_confusable and folded_label == off_label),
                match_kind=kind,  # type: ignore[arg-type]
            )
        )

    matches.sort(key=lambda m: (m.match_kind == "exact_match", m.jaro_winkler_similarity), reverse=True)
    return matches


def detect_header_mismatches(
    inp: IdentityCheckInput,
    *,
    allowlist: Mapping[str, str] | None = None,
) -> list[HeaderMismatch]:
    """Detect sender, display-name, Reply-To, and claimed-org mismatches."""
    brands = dict(DEFAULT_BRAND_ALLOWLIST)
    if allowlist:
        brands.update({k.lower(): v.lower() for k, v in allowlist.items()})

    sender_domain = extract_domain_from_email(inp.sender_email) or inp.domain.strip().lower().rstrip(".")
    reply_domain = (inp.reply_to_domain or "").strip().lower().rstrip(".")
    mismatches: list[HeaderMismatch] = []

    if sender_domain and reply_domain and sender_domain != reply_domain:
        mismatches.append(
            HeaderMismatch(
                mismatch_type="sender_reply_to_mismatch",
                severity="high",
                detail=f"Sender domain '{sender_domain}' differs from Reply-To domain '{reply_domain}'.",
                verified_org_mismatch=True,
            )
        )

    claimed_key = inp.claimed_org.strip().lower()
    display_lower = inp.display_name.strip().lower()

    for brand, official in brands.items():
        domain_matches = sender_domain == official or sender_domain.endswith(f".{official}")
        if brand in claimed_key and sender_domain and not domain_matches:
            if sender_domain in _FREE_MAIL_DOMAINS:
                mismatches.append(
                    HeaderMismatch(
                        mismatch_type="free_mail_org_impersonation",
                        severity="high",
                        detail=f"Claimed org '{inp.claimed_org}' sent from free mail provider '{sender_domain}'.",
                        verified_org_mismatch=True,
                    )
                )
            else:
                mismatches.append(
                    HeaderMismatch(
                        mismatch_type="claimed_org_domain_mismatch",
                        severity="high",
                        detail=f"Claimed org '{inp.claimed_org}' does not match official domain '{official}' (saw '{sender_domain}').",
                        verified_org_mismatch=True,
                    )
                )
        elif brand in display_lower and sender_domain and not domain_matches:
            mismatches.append(
                HeaderMismatch(
                    mismatch_type="display_name_brand_spoof",
                    severity="high",
                    detail=f"Display name '{inp.display_name}' references '{brand}' but sender domain is '{sender_domain}'.",
                    verified_org_mismatch=True,
                )
            )

    return mismatches


def verify_domain_dns_rdap(domain: str, *, timeout_seconds: float = 3.0) -> DomainVerificationMeta:
    """Check MX/SPF/TXT/CAA presence and RDAP age with graceful unknown fallback."""
    if not domain:
        return DomainVerificationMeta(note="No domain supplied.")

    dns = lookup_dns_summary(domain, timeout_seconds=timeout_seconds)
    rdap = lookup_rdap_summary(domain, timeout_seconds=timeout_seconds)

    if dns.status == "unknown":
        return DomainVerificationMeta(
            dns_status="unknown",
            rdap_status=rdap.status,
            domain_age_days=rdap.domain_age_days,
            note=dns.note or rdap.note or "DNS/RDAP verification unavailable.",
        )

    has_spf = any("v=spf1" in txt.lower() for txt in dns.txt_records) if dns.txt_records else None
    return DomainVerificationMeta(
        dns_status=dns.status,
        has_mx=bool(dns.mx_records) if dns.status == "ok" else None,
        has_spf=has_spf,
        has_txt=bool(dns.txt_records) if dns.status == "ok" else None,
        has_caa=None,  # CAA requires explicit dnspython CAA query when enabled
        rdap_status=rdap.status,
        domain_age_days=rdap.domain_age_days,
        note=dns.note or rdap.note,
    )
