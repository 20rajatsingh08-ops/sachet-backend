"""Deterministic rule/cue detectors, safe URL extractor, and SPF/DKIM/DMARC evidence parser."""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence

from app.agents.communication_threat.schemas import (
    AUTH_EVIDENCE_ONLY_NOTE,
    AuthOutcome,
    AuthSignal,
    CueMatch,
    ExtractedUrl,
)
from app.agents.url_intelligence.tools import normalize_url_safe
from app.integrations.safe_fetcher import UnsafeTargetError
from app.services.redaction_guard import redaction_guard

_URL_CANDIDATE_RE = re.compile(r"https?://[^\s<>'\"()\[\]]+", re.IGNORECASE)
_SHORTENERS = frozenset(
    {"bit.ly", "tinyurl.com", "t.co", "rb.gy", "is.gd", "cutt.ly", "shorturl.at", "ow.ly"}
)

_RISKY_EXTENSIONS = frozenset(
    {
        ".exe",
        ".scr",
        ".bat",
        ".cmd",
        ".ps1",
        ".vbs",
        ".js",
        ".jse",
        ".hta",
        ".iso",
        ".img",
        ".msi",
        ".docm",
        ".xlsm",
        ".pptm",
        ".zip",
        ".rar",
        ".7z",
    }
)
_DOUBLE_EXT_RE = re.compile(r"\.(?:pdf|doc|docx|xls|xlsx|jpg|png|txt)\.(?:exe|scr|js|vbs|hta|ps1|iso)$", re.I)

_CUE_PATTERNS: tuple[tuple[str, str, str, float, re.Pattern[str]], ...] = (
    (
        "urgency",
        "Urgency / coercion pressure",
        "medium",
        22.0,
        re.compile(
            r"\b(?:urgent|immediately|act now|final notice|account suspended|within 24 hours|"
            r"locked out|expire(?:s|d)? today|immediate action required)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "credential_lure",
        "Credential / OTP harvesting lure",
        "high",
        38.0,
        re.compile(
            r"\b(?:verify your (?:password|account|login)|share (?:your )?otp|one[- ]time password|"
            r"security code|confirm your credentials|reset your password now|enter your pin)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "payment_scam",
        "Payment / UPI / wire / gift-card lure",
        "high",
        36.0,
        re.compile(
            r"\b(?:upi|wire transfer|gift card|google play card|apple card|bitcoin|crypto wallet|"
            r"customs fee|parcel fee|refund fee|overdue invoice|send payment|bank transfer)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "impersonation",
        "Authority / brand impersonation cue",
        "medium",
        20.0,
        re.compile(
            r"\b(?:ceo request|it helpdesk|fraud department|irs|tax authority|"
            r"customs office|bank security team|confidential favor)\b",
            re.IGNORECASE,
        ),
    ),
)


def defang_url(url: str) -> str:
    """Return a non-clickable defanged representation for safe logs/reports."""
    return (
        url.replace("https://", "hxxps://")
        .replace("http://", "hxxp://")
        .replace(".", "[.]")
    )


def _extract_email_domain(addr: str) -> str:
    if "@" not in addr:
        return ""
    domain = addr.split("@")[-1].strip().strip(">'\"").lower().rstrip(".")
    return domain


def extract_urls_safe(text: str) -> list[ExtractedUrl]:
    """Extract and normalize links without performing any outbound network fetch."""
    seen: set[str] = set()
    extracted: list[ExtractedUrl] = []

    for match in _URL_CANDIDATE_RE.findall(text):
        raw = match.rstrip(".,;:!?")
        try:
            info = normalize_url_safe(raw)
        except UnsafeTargetError:
            if raw not in seen:
                seen.add(raw)
                extracted.append(
                    ExtractedUrl(
                        raw_defanged=defang_url(redaction_guard.redact(raw).sanitized_text),
                        normalized_url="[BLOCKED_OR_INVALID_SCHEME]",
                        blocked_scheme=True,
                    )
                )
            continue

        if info.normalized_url in seen:
            continue
        seen.add(info.normalized_url)
        extracted.append(
            ExtractedUrl(
                raw_defanged=defang_url(info.normalized_url),
                normalized_url=info.normalized_url,
                domain=info.ascii_hostname,
                has_punycode=info.has_punycode or info.has_mixed_script,
                has_ip_literal=info.has_ip_literal,
                is_shortener=(info.registered_domain in _SHORTENERS or info.ascii_hostname in _SHORTENERS),
                blocked_scheme=False,
            )
        )
    return extracted


def _parse_outcome(text: str, protocol: str) -> AuthOutcome:
    match = re.search(rf"\b{protocol}\s*=\s*(pass|fail|softfail|neutral|none)\b", text, re.IGNORECASE)
    if match:
        return match.group(1).lower()  # type: ignore[return-value]
    return "unknown"


def parse_auth_headers(headers: Mapping[str, str]) -> AuthSignal:
    """Parse SPF/DKIM/DMARC as supporting evidence ONLY (never proof of trustworthiness)."""
    lowered = {k.strip().lower(): str(v) for k, v in headers.items()}
    auth_results = lowered.get("authentication-results", "")
    received_spf = lowered.get("received-spf", "")

    spf = _parse_outcome(auth_results, "spf")
    if spf == "unknown" and received_spf:
        spf_match = re.match(r"^\s*(pass|fail|softfail|neutral|none)\b", received_spf, re.IGNORECASE)
        if spf_match:
            spf = spf_match.group(1).lower()  # type: ignore[return-value]

    dkim = _parse_outcome(auth_results, "dkim")
    dmarc = _parse_outcome(auth_results, "dmarc")
    return AuthSignal(
        spf=spf,
        dkim=dkim,
        dmarc=dmarc,
        treated_as_evidence_only=True,
        note=AUTH_EVIDENCE_ONLY_NOTE,
    )


def detect_communication_cues(
    *,
    sanitized_text: str,
    sender: str = "",
    reply_to: str | None = None,
    attachments_meta: Sequence[str] = (),
) -> list[CueMatch]:
    """Run deterministic rule detectors over redacted communication text & metadata."""
    cues: list[CueMatch] = []

    for category, label, severity, weight, pattern in _CUE_PATTERNS:
        m = pattern.search(sanitized_text)
        if m:
            start = max(0, m.start() - 20)
            end = min(len(sanitized_text), m.end() + 20)
            snippet = sanitized_text[start:end].replace("\n", " ").strip()
            cues.append(
                CueMatch(
                    category=category,  # type: ignore[arg-type]
                    label=label,
                    severity=severity,  # type: ignore[arg-type]
                    weight=weight,
                    snippet_redacted=snippet,
                )
            )

    sender_domain = _extract_email_domain(sender)
    reply_domain = _extract_email_domain(reply_to or "")
    if sender_domain and reply_domain and sender_domain != reply_domain:
        cues.append(
            CueMatch(
                category="reply_to_mismatch",
                label="Sender / Reply-To domain mismatch",
                severity="high",
                weight=32.0,
                snippet_redacted=f"from={sender_domain} reply_to={reply_domain}",
            )
        )

    for raw_name in attachments_meta:
        name = raw_name.strip().lower()
        if not name:
            continue
        if _DOUBLE_EXT_RE.search(name):
            cues.append(
                CueMatch(
                    category="attachment_risk",
                    label="Double-extension attachment",
                    severity="critical",
                    weight=48.0,
                    snippet_redacted=redaction_guard.redact(raw_name).sanitized_text[:80],
                )
            )
        elif any(name.endswith(ext) for ext in _RISKY_EXTENSIONS):
            cues.append(
                CueMatch(
                    category="attachment_risk",
                    label="Risky attachment extension",
                    severity="high",
                    weight=30.0,
                    snippet_redacted=redaction_guard.redact(raw_name).sanitized_text[:80],
                )
            )

    return cues
