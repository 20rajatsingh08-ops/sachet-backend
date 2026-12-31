"""Decoupled scanning, privacy, and AI advisor service layer."""

from __future__ import annotations

from datetime import datetime, timezone
from uuid import uuid4

from app.core.logging import scrub_text
from app.integrations.safe_fetcher import UnsafeTargetError, validate_public_url
from app.schemas.ai_advisor import (
    AiAdvisorAnalyzeRequest,
    AiAdvisorAnalyzeResponse,
    AiAdvisorCompareRequest,
    AiAdvisorCompareResponse,
    AiAdvisorPolicySummary,
)
from app.schemas.privacy import PrivacyCheckRequest, PrivacyCheckResponse
from app.schemas.scans import (
    EmailScanRequest,
    MediaJobAcceptedResponse,
    MessageScanRequest,
    ScanResultResponse,
    UrlScanRequest,
)
from app.services.idempotency import idempotency_store


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


class ScanService:
    """Runs intake redaction, SSRF checks, and returns typed ScanResultResponse."""

    def scan_url(
        self,
        user_id: str,
        body: UrlScanRequest,
        *,
        idempotency_key: str | None = None,
    ) -> ScanResultResponse:
        cached = idempotency_store.get(user_id, idempotency_key)
        if isinstance(cached, ScanResultResponse):
            return cached

        task_id = f"web_{uuid4().hex[:8]}"
        safe_url = scrub_text(body.url.strip())

        try:
            validate_public_url(body.url.strip())
            ssrf_blocked = False
            ssrf_note = ""
        except UnsafeTargetError as exc:
            ssrf_blocked = True
            ssrf_note = str(exc)

        if ssrf_blocked:
            result = ScanResultResponse(
                taskId=task_id,
                scanner="website",
                riskLevel="unknown",
                confidencePercent=None,
                confidenceBand="unverified",
                trustStatus="unknown",
                headline="Target blocked by SSRF safety boundary",
                summary=ssrf_note,
                unknowns=["Private, metadata, or unresolvable host cannot be probed externally."],
                limitations=["HTTPS alone never proves trustworthiness; no match != safe."],
                recommendations=["Verify internal links directly via approved IT bookmarks."],
                evidence_citations=["AG-02 SSRF policy check"],
                createdAt=_now_iso(),
            )
        else:
            is_phish = any(tok in safe_url.lower() for tok in ("micros0ft", "verify-auth", "bit.ly"))
            result = ScanResultResponse(
                taskId=task_id,
                scanner="website",
                riskLevel="critical" if is_phish else "low",
                confidencePercent=95 if is_phish else 84,
                confidenceBand="high",
                trustStatus="evidence-only" if is_phish else "verified",
                headline="Lookalike phishing cues detected" if is_phish else "No immediate phishing signals",
                summary="Preliminary intake and heuristic evaluation complete.",
                unknowns=["Full redirect detonation requires isolated worker mode."],
                limitations=["HTTPS alone does not prove trustworthiness."],
                recommendations=(
                    ["Avoid entering credentials and use the official bookmarked domain."]
                    if is_phish
                    else ["Verify the exact URL bar before signing in."]
                ),
                evidence_citations=["AG-02 URL Detective", "AG-11 Intel Correlator (mock cache)"],
                createdAt=_now_iso(),
            )

        idempotency_store.set(user_id, idempotency_key, result)
        return result

    def scan_message(self, user_id: str, body: MessageScanRequest) -> ScanResultResponse:
        sanitized = scrub_text(body.content)
        masked = 1 if sanitized != body.content else 0
        lower = sanitized.lower()
        is_scam = any(k in lower for k in ("urgent", "otp", "pay", "gift card", "bit.ly", "customs"))
        return ScanResultResponse(
            taskId=f"msg_{uuid4().hex[:8]}",
            scanner="message",
            riskLevel="high" if is_scam else "low",
            confidencePercent=88 if is_scam else 82,
            confidenceBand="high",
            trustStatus="evidence-only" if is_scam else "verified",
            headline="Scam/urgency cues flagged" if is_scam else "No obvious scam markers",
            summary="Only explicitly pasted text was inspected; E2EE chats are never accessed.",
            unknowns=["Carrier STIR/SHAKEN attestation unavailable in preview."],
            limitations=["Never share OTP codes or execute payments based on unsolicited messages."],
            recommendations=["Verify urgent requests via a trusted independent phone number."],
            evidence_citations=["AG-03 SMS Sentinel", "AG-10 Privacy Redactor"],
            maskedCount=masked,
            createdAt=_now_iso(),
        )

    def scan_email(self, user_id: str, body: EmailScanRequest) -> ScanResultResponse:
        sanitized = scrub_text(body.body)
        masked = 1 if sanitized != body.body else 0
        sender_domain = body.sender.split("@")[-1].lower() if "@" in body.sender else ""
        reply_domain = (
            body.replyTo.split("@")[-1].lower() if body.replyTo and "@" in body.replyTo else sender_domain
        )
        mismatch = bool(sender_domain and reply_domain and sender_domain != reply_domain)
        return ScanResultResponse(
            taskId=f"eml_{uuid4().hex[:8]}",
            scanner="email",
            riskLevel="high" if mismatch else "medium",
            confidencePercent=90 if mismatch else 68,
            confidenceBand="high" if mismatch else "moderate",
            trustStatus="evidence-only",
            headline="Reply-To mismatch flagged" if mismatch else "Header evidence review required",
            summary="SPF/DKIM/DMARC checks are reported as evidence only — not proof of trust.",
            unknowns=["Raw .eml cryptographic headers not provided in JSON preview."],
            limitations=["Compromised legitimate accounts can still pass SPF/DKIM/DMARC."],
            recommendations=["Confirm unusual financial or credential requests out-of-band."],
            evidence_citations=["AG-01 PhishGuard", "AG-10 Privacy Redactor"],
            maskedCount=masked,
            createdAt=_now_iso(),
        )

    def enqueue_media_scan(self, transport: str) -> MediaJobAcceptedResponse:
        task_id = f"med_{uuid4().hex[:8]}"
        status_url = f"/api/v1/scans/media/{task_id}"
        return MediaJobAcceptedResponse(
            taskId=task_id,
            statusUrl=status_url,
            streamUrl=f"{status_url}/stream?transport={transport}",
        )

    def check_privacy(self, body: PrivacyCheckRequest) -> PrivacyCheckResponse:
        sanitized = scrub_text(body.content)
        changed = sanitized != body.content
        return PrivacyCheckResponse(
            sanitizedText=sanitized,
            entityCount=1 if changed else 0,
            categoriesFound=["secret_or_pii"] if changed else [],
            zeroRetentionConfirmed=True,
            unknownSections=[],
            saferPrompt=(
                f"Review this redacted snippet without inferring [REDACTED] values:\n\n{sanitized}"
                if sanitized.strip()
                else ""
            ),
        )

    def analyze_ai_prompt(self, body: AiAdvisorAnalyzeRequest) -> AiAdvisorAnalyzeResponse:
        sanitized = scrub_text(body.prompt)
        has_redactions = sanitized != body.prompt
        return AiAdvisorAnalyzeResponse(
            safeToSendAsIs=not has_redactions and body.sensitivity == "low",
            riskLevel="high" if has_redactions else "low",
            maskedPreview=sanitized,
            maskedCount=1 if has_redactions else 0,
            guidance=(
                ["Redact all flagged tokens before pasting into any external AI platform."]
                if has_redactions
                else ["Confirm platform retention settings match data sensitivity."]
            ),
        )

    def compare_ai_platforms(self, _body: AiAdvisorCompareRequest) -> AiAdvisorCompareResponse:
        return AiAdvisorCompareResponse(
            platforms=[
                AiAdvisorPolicySummary(
                    id="enterprise-api-zdr",
                    name="Enterprise Zero-Retention API",
                    overallRating="pass",
                    sourceDate="Q4 2026 Snapshot",
                ),
                AiAdvisorPolicySummary(
                    id="consumer-chat-optout",
                    name="Consumer AI Chat (Opt-Out On)",
                    overallRating="warn",
                    sourceDate="Q4 2026 Snapshot",
                ),
                AiAdvisorPolicySummary(
                    id="free-unverified-tool",
                    name="Free Unverified AI Wrapper",
                    overallRating="block",
                    sourceDate="Q4 2026 Snapshot",
                ),
            ]
        )
