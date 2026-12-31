"""Service layer for Agent 2 (Communication Threat Detection)."""

from __future__ import annotations

from app.agents.communication_threat.schemas import (
    AUTH_EVIDENCE_ONLY_NOTE,
    NO_E2EE_ACCESS_NOTE,
    AuthSignal,
    CommunicationFindingOutput,
    CommunicationInput,
)
from app.agents.communication_threat.tools import (
    detect_communication_cues,
    extract_urls_safe,
    parse_auth_headers,
)
from app.agents.orchestrator.schemas import EvidenceItem
from app.core.logging import get_logger
from app.services.redaction_guard import redaction_guard

logger = get_logger("cyberguard.communication_threat.service")


class CommunicationThreatService:
    """Combines rule cues, auth-header evidence, and extracted URLs with mandatory redaction."""

    def analyze(self, inp: CommunicationInput) -> CommunicationFindingOutput:
        agent_code = "AG-01" if inp.channel == "email" else "AG-03"
        combined_raw = "\n".join(part for part in (inp.subject, inp.body) if part).strip()

        # Scrub secrets/PII BEFORE rule snippets, logging, or downstream findings.
        redaction = redaction_guard.redact(combined_raw)
        sanitized = redaction.sanitized_text

        logger.info(
            "comms_threat.analyze.start",
            extra={
                "extra_fields": {
                    "task_id": inp.task_id,
                    "channel": inp.channel,
                    "masked_count": redaction.total_count,
                    "attachment_count": len(inp.attachments_meta),
                }
            },
        )

        if not sanitized and not inp.sender and not inp.attachments_meta:
            return CommunicationFindingOutput(
                agent_code=agent_code,
                status="unknown",
                channel=inp.channel,
                masked_token_count=0,
                risk_signal=None,
                confidence=None,
                unknowns=["No message body, sender, or attachment metadata provided."],
                limitations=[AUTH_EVIDENCE_ONLY_NOTE, NO_E2EE_ACCESS_NOTE],
                summary="Insufficient communication content to evaluate.",
            )

        auth_signal = (
            parse_auth_headers(inp.headers) if inp.channel == "email" else AuthSignal()
        )
        urls = extract_urls_safe(combined_raw)
        cues = detect_communication_cues(
            sanitized_text=sanitized,
            sender=inp.sender,
            reply_to=inp.reply_to,
            attachments_meta=inp.attachments_meta,
        )

        unknowns: list[str] = []
        evidence: list[EvidenceItem] = []
        score = 8.0

        for idx, cue in enumerate(cues, start=1):
            score += cue.weight
            evidence.append(
                EvidenceItem(
                    id=f"ev-{inp.task_id}-cue-{idx}",
                    label=cue.label,
                    detail=cue.snippet_redacted,
                    severity=cue.severity,
                    source=agent_code,
                    reliability="B",
                )
            )

        # Auth header failures add supporting risk evidence; PASS NEVER cancels lure cues!
        if inp.channel == "email":
            auth_fails = [
                proto.upper()
                for proto, val in (
                    ("spf", auth_signal.spf),
                    ("dkim", auth_signal.dkim),
                    ("dmarc", auth_signal.dmarc),
                )
                if val in {"fail", "softfail"}
            ]
            if auth_fails:
                score += 24.0
                evidence.append(
                    EvidenceItem(
                        id=f"ev-{inp.task_id}-auth-fail",
                        label=f"Email auth failure ({', '.join(auth_fails)})",
                        detail=AUTH_EVIDENCE_ONLY_NOTE,
                        severity="high",
                        source=agent_code,
                        reliability="A",
                    )
                )
            elif all(v == "unknown" for v in (auth_signal.spf, auth_signal.dkim, auth_signal.dmarc)):
                unknowns.append("SPF/DKIM/DMARC headers absent or unverified.")
        else:
            unknowns.append("Carrier STIR/SHAKEN attestation unavailable for SMS/chat text.")

        for idx, u in enumerate(urls, start=1):
            if u.has_punycode:
                score += 28.0
                evidence.append(
                    EvidenceItem(
                        id=f"ev-{inp.task_id}-url-{idx}",
                        label="Punycode/homograph link in message",
                        detail=u.raw_defanged,
                        severity="high",
                        source=agent_code,
                        reliability="A",
                    )
                )
            elif u.is_shortener or u.has_ip_literal:
                score += 18.0
                evidence.append(
                    EvidenceItem(
                        id=f"ev-{inp.task_id}-url-{idx}",
                        label="Shortened or IP-literal link in message",
                        detail=u.raw_defanged,
                        severity="medium",
                        source=agent_code,
                        reliability="B",
                    )
                )

        final_score = round(min(100.0, score), 1)
        confidence = 82.0 if not unknowns else 68.0
        summary = (
            f"Detected {len(cues)} communication cue(s) and {len(urls)} link(s) "
            f"(channel={inp.channel}, masked={redaction.total_count})."
        )
        return CommunicationFindingOutput(
            agent_code=agent_code,
            status="complete",
            channel=inp.channel,
            auth_signal=auth_signal,
            extracted_urls=urls,
            cues=cues,
            masked_token_count=redaction.total_count,
            risk_signal=final_score,
            confidence=confidence,
            evidence_citations=evidence,
            unknowns=unknowns,
            limitations=[AUTH_EVIDENCE_ONLY_NOTE, NO_E2EE_ACCESS_NOTE],
            summary=summary,
        )
