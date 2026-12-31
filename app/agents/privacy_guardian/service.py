"""Service layer for Agent 5 (Privacy Guardian / AG-10) enforcing zero raw-secret leakage."""

from __future__ import annotations

from collections import Counter

from app.agents.orchestrator.schemas import EvidenceItem
from app.agents.privacy_guardian.schemas import (
    PRIVACY_LIMITATION_NOTE,
    OcrExtractionResult,
    PrivacyFindingOutput,
    PrivacyScanInput,
    RedactionResult,
)
from app.agents.privacy_guardian.tools import (
    apply_redaction_spans,
    detect_entities_with_presidio_or_fallback,
    extract_ocr_text_safe,
)
from app.core.logging import get_logger

logger = get_logger("cyberguard.privacy_guardian.service")

_HIGH_SEVERITY_TYPES = frozenset(
    {"PRIVATE_KEY", "API_KEY", "JWT", "BEARER_TOKEN", "PASSWORD", "SSN", "CARD_PAN", "HIGH_ENTROPY_SECRET"}
)


class PrivacyGuardianService:
    """Computes redaction spans locally and prevents raw secrets from entering logs/previews."""

    def analyze(self, inp: PrivacyScanInput) -> PrivacyFindingOutput:
        combined = "\n".join(part for part in (inp.text, inp.prompt) if part).strip()
        unknowns: list[str] = []
        ocr_res = OcrExtractionResult(status="skipped")

        if inp.ocr_enabled:
            ocr_res = extract_ocr_text_safe(inp.ocr_file_bytes, inp.ocr_content_type)
            if ocr_res.status == "ok" and ocr_res.extracted_text:
                combined = f"{combined}\n{ocr_res.extracted_text}".strip()
            else:
                unknowns.append(ocr_res.note or "OCR text unreadable or unavailable.")

        if not combined:
            return PrivacyFindingOutput(
                status="unknown",
                redaction=RedactionResult(
                    redacted_text="",
                    local_only_enforced=inp.local_only,
                    ocr_status=ocr_res.status,
                ),
                risk_signal=None,
                confidence=None,
                unknowns=unknowns or ["No text, prompt, or readable OCR content supplied."],
                limitations=[PRIVACY_LIMITATION_NOTE],
                summary="No scannable content supplied for privacy inspection.",
            )

        entities, backend = detect_entities_with_presidio_or_fallback(
            combined,
            use_presidio=True,
        )
        redacted_text = apply_redaction_spans(combined, entities)
        counts = dict(Counter(e.entity_type for e in entities))

        # Log counts & categories ONLY — never raw text or secret values.
        logger.info(
            "privacy_guardian.analyze.done",
            extra={
                "extra_fields": {
                    "task_id": inp.task_id,
                    "entity_total": len(entities),
                    "categories": sorted(counts.keys()),
                    "local_only": inp.local_only,
                    "backend": backend,
                }
            },
        )

        safer_prompt = (
            "Review the redacted content below without inferring any [REDACTED] placeholders:\n\n"
            f"{redacted_text}"
            if entities
            else redacted_text
        )

        evidence: list[EvidenceItem] = []
        high_hits = sum(c for t, c in counts.items() if t in _HIGH_SEVERITY_TYPES)
        for etype, count in sorted(counts.items()):
            evidence.append(
                EvidenceItem(
                    id=f"ev-{inp.task_id}-{etype.lower()}",
                    label=f"Redacted {etype} ({count})",
                    detail=f"Replaced {count} {etype} span(s) with safe placeholders (raw value withheld).",
                    severity="critical" if etype == "PRIVATE_KEY" else ("high" if etype in _HIGH_SEVERITY_TYPES else "medium"),
                    source="AG-10",
                    reliability="A",
                )
            )

        if high_hits > 0:
            risk_signal = round(min(100.0, 72.0 + high_hits * 8.0), 1)
        elif entities:
            risk_signal = round(min(65.0, 32.0 + len(entities) * 6.0), 1)
        else:
            risk_signal = 8.0

        confidence = 90.0 if not unknowns else 72.0
        summary = (
            f"Redacted {len(entities)} sensitive entity span(s) locally using {backend}."
            if entities
            else f"No common secret or PII spans detected ({backend})."
        )
        return PrivacyFindingOutput(
            status="complete",
            redaction=RedactionResult(
                redacted_text=redacted_text,
                entities=entities,
                entity_counts=counts,
                safer_prompt=safer_prompt,
                local_only_enforced=inp.local_only,
                ocr_status=ocr_res.status,
                recognizer_backend=backend,
            ),
            risk_signal=risk_signal,
            confidence=confidence,
            evidence_citations=evidence,
            unknowns=unknowns,
            limitations=[PRIVACY_LIMITATION_NOTE],
            summary=summary,
        )
