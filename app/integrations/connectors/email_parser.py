"""Safe .eml and raw email-header parser feeding comms_scan (AG-02/AG-03/AG-07/AG-08/AG-09/AG-10)."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from email import policy
from email.parser import BytesParser
from email.utils import parseaddr
from typing import Any, Literal

from app.core.logging import scrub_text
from app.integrations.connectors.base import extract_urls
from app.integrations.connectors.schemas import IntegrationPlatform, NormalizedIntakeItem

MAX_EMAIL_BYTES = 2 * 1024 * 1024  # 2 MB raw .eml bound
MAX_BODY_CHARS = 50_000
MAX_HEADER_CHARS = 4_000

AUTH_EVIDENCE_ONLY_NOTE = (
    "SPF, DKIM, and DMARC are supporting authentication evidence only — "
    "passing headers NEVER prove an email is trustworthy or safe."
)

_AUTH_MECH_RE = {
    "spf": re.compile(r"\bspf\s*=\s*(pass|fail|softfail|neutral|none|temperror|permerror)\b", re.I),
    "dkim": re.compile(r"\bdkim\s*=\s*(pass|fail|neutral|none|temperror|permerror)\b", re.I),
    "dmarc": re.compile(r"\bdmarc\s*=\s*(pass|fail|bestguesspass|none|temperror|permerror)\b", re.I),
}


@dataclass(frozen=True)
class EmailAuthEvidenceSignals:
    spf: str = "unknown"
    dkim: str = "unknown"
    dmarc: str = "unknown"
    treated_as_evidence_only: Literal[True] = True
    note: str = AUTH_EVIDENCE_ONLY_NOTE


@dataclass(frozen=True)
class ParsedEmailResult:
    from_display_name: str
    from_address: str
    from_domain: str
    reply_to_address: str
    reply_to_domain: str
    return_path: str
    subject: str
    message_id: str
    date: str
    body_text: str
    extracted_urls: list[str]
    evidence_signals: EmailAuthEvidenceSignals
    impersonation_hints: list[str] = field(default_factory=list)
    truncated: bool = False
    unknowns: list[str] = field(default_factory=list)


def _domain_of(addr: str) -> str:
    if "@" not in addr:
        return ""
    return addr.rsplit("@", 1)[-1].strip().lower()


def _parse_auth_signals(auth_results: str, received_spf: str, has_dkim_sig: bool) -> EmailAuthEvidenceSignals:
    combined = f"{auth_results}\n{received_spf}"
    spf_m = _AUTH_MECH_RE["spf"].search(combined)
    dkim_m = _AUTH_MECH_RE["dkim"].search(combined)
    dmarc_m = _AUTH_MECH_RE["dmarc"].search(combined)

    spf = spf_m.group(1).lower() if spf_m else "unknown"
    dkim = dkim_m.group(1).lower() if dkim_m else ("present_unverified" if has_dkim_sig else "unknown")
    dmarc = dmarc_m.group(1).lower() if dmarc_m else "unknown"

    return EmailAuthEvidenceSignals(
        spf=spf,
        dkim=dkim,
        dmarc=dmarc,
        treated_as_evidence_only=True,
        note=AUTH_EVIDENCE_ONLY_NOTE,
    )


def parse_raw_email(raw_eml: bytes | str) -> ParsedEmailResult:
    """Safely parse raw .eml bytes/text with strict size bounds and zero attachment execution."""
    raw_bytes = raw_eml.encode("utf-8", errors="replace") if isinstance(raw_eml, str) else raw_eml
    truncated = False
    if len(raw_bytes) > MAX_EMAIL_BYTES:
        raw_bytes = raw_bytes[:MAX_EMAIL_BYTES]
        truncated = True

    msg = BytesParser(policy=policy.default).parsebytes(raw_bytes)

    from_display, from_addr = parseaddr(str(msg.get("From", ""))[:MAX_HEADER_CHARS])
    _, reply_to_addr = parseaddr(str(msg.get("Reply-To", ""))[:MAX_HEADER_CHARS])
    _, return_path_addr = parseaddr(str(msg.get("Return-Path", ""))[:MAX_HEADER_CHARS])

    from_addr = from_addr.strip().lower()
    reply_to_addr = reply_to_addr.strip().lower()
    from_domain = _domain_of(from_addr)
    reply_to_domain = _domain_of(reply_to_addr)

    subject = scrub_text(str(msg.get("Subject", ""))[:MAX_HEADER_CHARS])
    message_id = scrub_text(str(msg.get("Message-ID", ""))[:256])
    date_hdr = scrub_text(str(msg.get("Date", ""))[:128])
    auth_results = str(msg.get("Authentication-Results", ""))[:MAX_HEADER_CHARS]
    received_spf = str(msg.get("Received-SPF", ""))[:MAX_HEADER_CHARS]
    has_dkim_sig = bool(msg.get("DKIM-Signature"))

    evidence_signals = _parse_auth_signals(auth_results, received_spf, has_dkim_sig)

    # Extract text/plain body safely (never execute HTML or attachments).
    body_parts: list[str] = []
    if msg.is_multipart():
        for part in msg.walk():
            if part.get_content_disposition() == "attachment":
                continue
            if part.get_content_type() == "text/plain":
                try:
                    body_parts.append(str(part.get_content()))
                except Exception:
                    continue
    else:
        if msg.get_content_type() in {"text/plain", "text/html"}:
            try:
                body_parts.append(str(msg.get_content()))
            except Exception:
                body_parts.append("")

    raw_body = "\n".join(body_parts)
    if len(raw_body) > MAX_BODY_CHARS:
        raw_body = raw_body[:MAX_BODY_CHARS]
        truncated = True
    safe_body = scrub_text(raw_body)

    impersonation_hints: list[str] = []
    if reply_to_domain and from_domain and reply_to_domain != from_domain:
        impersonation_hints.append(
            f"Reply-To domain '{reply_to_domain}' differs from From domain '{from_domain}'."
        )
    if from_display and "@" in from_display and from_display.strip().lower() != from_addr:
        impersonation_hints.append(
            "Display name contains an email address differing from the actual From address."
        )

    unknowns: list[str] = []
    if truncated:
        unknowns.append("Oversized email header/body was truncated to safe bounds; tail content was not scanned.")
    if evidence_signals.dmarc == "unknown":
        unknowns.append("DMARC authentication result was absent from headers.")

    urls = extract_urls(safe_body)
    return ParsedEmailResult(
        from_display_name=scrub_text(from_display),
        from_address=from_addr,
        from_domain=from_domain,
        reply_to_address=reply_to_addr,
        reply_to_domain=reply_to_domain,
        return_path=return_path_addr.strip().lower(),
        subject=subject,
        message_id=message_id,
        date=date_hdr,
        body_text=safe_body,
        extracted_urls=urls,
        evidence_signals=evidence_signals,
        impersonation_hints=impersonation_hints,
        truncated=truncated,
        unknowns=unknowns,
    )


def email_to_normalized_intake(
    raw_eml: bytes | str,
    *,
    platform: Literal["gmail", "outlook"] = "gmail",
    user_id: str | None = None,
    consent_verified: bool = True,
) -> NormalizedIntakeItem:
    """Parse raw .eml/headers and normalize into NormalizedIntakeItem for comms_scan."""
    parsed = parse_raw_email(raw_eml)
    plat_enum = (
        IntegrationPlatform.OUTLOOK
        if platform == "outlook"
        else IntegrationPlatform.GMAIL
    )
    combined_text = "\n".join(
        part
        for part in (
            f"Subject: {parsed.subject}" if parsed.subject else "",
            parsed.body_text,
            *parsed.impersonation_hints,
        )
        if part
    )
    meta: dict[str, Any] = {
        "from_domain": parsed.from_domain,
        "reply_to_domain": parsed.reply_to_domain,
        "return_path": parsed.return_path,
        "spf": parsed.evidence_signals.spf,
        "dkim": parsed.evidence_signals.dkim,
        "dmarc": parsed.evidence_signals.dmarc,
        "auth_evidence_only": True,
        "impersonation_hints": parsed.impersonation_hints,
        "truncated": parsed.truncated,
    }
    return NormalizedIntakeItem(
        platform=plat_enum,
        external_message_id=parsed.message_id or f"eml_{abs(hash(parsed.subject))}",
        user_id=user_id,
        sender_handle=parsed.from_address,
        sender_display_name=parsed.from_display_name,
        text_content=combined_text,
        extracted_urls=parsed.extracted_urls,
        metadata=meta,
        consent_verified=consent_verified,
    )
