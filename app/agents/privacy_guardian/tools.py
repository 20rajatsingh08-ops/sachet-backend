"""High-precision regex, entropy, lazy Presidio/spaCy wrapper, and isolated OCR helper."""

from __future__ import annotations

import math
import re
from collections import Counter
from collections.abc import Sequence

from app.agents.privacy_guardian.schemas import DetectedEntity, OcrExtractionResult

# Strict OCR allowlist and size cap.
_OCR_ALLOWED_MIMES = frozenset({"image/png", "image/jpeg", "image/webp", "application/pdf"})
_OCR_MAX_BYTES = 10 * 1024 * 1024  # 10 MB

_REGEX_RECOGNIZERS: tuple[tuple[str, float, re.Pattern[str]], ...] = (
    (
        "PRIVATE_KEY",
        0.99,
        re.compile(
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"
        ),
    ),
    (
        "API_KEY",
        0.96,
        re.compile(
            r"\b(?:sk-[A-Za-z0-9_-]{12,}|cg_(?:live|test)_[A-Za-z0-9_-]{8,}"
            r"|ghp_[A-Za-z0-9]{16,}|gho_[A-Za-z0-9]{16,}"
            r"|xox[bpars]-[A-Za-z0-9-]{10,}"
            r"|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{20,})\b"
        ),
    ),
    (
        "JWT",
        0.95,
        re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{6,}\b"),
    ),
    (
        "BEARER_TOKEN",
        0.94,
        re.compile(r"\bBearer\s+[A-Za-z0-9\-._~+/]+=*", re.IGNORECASE),
    ),
    (
        "PASSWORD",
        0.92,
        re.compile(
            r"\b(?:password|passwd|pwd|client_secret|db_pass)\s*[:=]\s*['\"]?[^\s'\",;]{4,}['\"]?",
            re.IGNORECASE,
        ),
    ),
    (
        "EMAIL",
        0.95,
        re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
    ),
    (
        "SSN",
        0.94,
        re.compile(r"\b(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b"),
    ),
    (
        "CARD_PAN",
        0.92,
        re.compile(r"\b(?:\d{4}[\s-]){3}\d{4}\b"),
    ),
    (
        "PHONE",
        0.86,
        re.compile(r"(?<!\w)(?:\+?\d{1,3}[\s.-]?)?\(?\d{3}\)?[\s.-]\d{3}[\s.-]\d{4}(?!\w)"),
    ),
    (
        "STREET_ADDRESS",
        0.74,
        re.compile(
            r"\b\d{1,5}\s+[A-Z][a-zA-Z0-9.\s]{2,28}\s+"
            r"(?:Street|St|Avenue|Ave|Road|Rd|Boulevard|Blvd|Lane|Ln|Drive|Dr|Court|Ct)\b\.?",
            re.IGNORECASE,
        ),
    ),
)

_HIGH_ENTROPY_CANDIDATE_RE = re.compile(r"\b[A-Za-z0-9_+/=-]{24,}\b")


def shannon_entropy(token: str) -> float:
    if not token:
        return 0.0
    counts = Counter(token)
    length = len(token)
    return -sum((cnt / length) * math.log2(cnt / length) for cnt in counts.values())


def mask_placeholder(entity_type: str) -> str:
    return f"[{entity_type.upper()}_REDACTED]"


def detect_high_entropy_secrets(text: str) -> list[DetectedEntity]:
    """Flag unlabelled high-entropy random tokens (never exposing raw values)."""
    entities: list[DetectedEntity] = []
    for match in _HIGH_ENTROPY_CANDIDATE_RE.finditer(text):
        tok = match.group(0)
        has_upper = any(c.isupper() for c in tok)
        has_lower = any(c.islower() for c in tok)
        has_digit = any(c.isdigit() for c in tok)
        if not (has_digit and (has_upper or has_lower)):
            continue
        if shannon_entropy(tok) >= 4.2:
            entities.append(
                DetectedEntity(
                    entity_type="HIGH_ENTROPY_SECRET",
                    start=match.start(),
                    end=match.end(),
                    confidence=0.78,
                    source="entropy",
                    masked_preview=mask_placeholder("SECRET"),
                )
            )
    return entities


def _detect_regex_entities(text: str) -> list[DetectedEntity]:
    found: list[DetectedEntity] = []
    for entity_type, conf, pattern in _REGEX_RECOGNIZERS:
        for match in pattern.finditer(text):
            found.append(
                DetectedEntity(
                    entity_type=entity_type,
                    start=match.start(),
                    end=match.end(),
                    confidence=conf,
                    source="regex",
                    masked_preview=mask_placeholder(entity_type),
                )
            )
    return found


def detect_entities_with_presidio_or_fallback(
    text: str,
    *,
    use_presidio: bool = True,
) -> tuple[list[DetectedEntity], str]:
    """Use Microsoft Presidio + spaCy lazily when installed, else regex + entropy fallback."""
    entities = _detect_regex_entities(text)
    entities.extend(detect_high_entropy_secrets(text))
    backend = "regex_entropy_fallback"

    if use_presidio:
        try:
            from presidio_analyzer import AnalyzerEngine  # type: ignore[import-not-found]

            engine = AnalyzerEngine()
            results = engine.analyze(
                text=text,
                language="en",
                entities=["EMAIL_ADDRESS", "PHONE_NUMBER", "CREDIT_CARD", "US_SSN", "LOCATION"],
            )
            for res in results:
                etype = str(res.entity_type).replace("_ADDRESS", "").replace("_NUMBER", "")
                entities.append(
                    DetectedEntity(
                        entity_type=etype,
                        start=int(res.start),
                        end=int(res.end),
                        confidence=round(min(1.0, max(0.0, float(res.score))), 2),
                        source="presidio",
                        masked_preview=mask_placeholder(etype),
                    )
                )
            backend = "presidio_spacy"
        except Exception:  # noqa: BLE001
            backend = "regex_entropy_fallback"

    return _resolve_overlaps(entities), backend


def _resolve_overlaps(entities: Sequence[DetectedEntity]) -> list[DetectedEntity]:
    """Keep highest-confidence / longest non-overlapping spans sorted by start offset."""
    ranked = sorted(
        entities,
        key=lambda e: (-e.confidence, -(e.end - e.start), e.start),
    )
    selected: list[DetectedEntity] = []
    for cand in ranked:
        if any(not (cand.end <= s.start or cand.start >= s.end) for s in selected):
            continue
        selected.append(cand)
    selected.sort(key=lambda e: e.start)
    return selected


def apply_redaction_spans(text: str, entities: Sequence[DetectedEntity]) -> str:
    """Replace detected non-overlapping spans with safe placeholders."""
    if not entities:
        return text
    parts: list[str] = []
    cursor = 0
    for ent in sorted(entities, key=lambda e: e.start):
        if ent.start < cursor:
            continue
        parts.append(text[cursor : ent.start])
        parts.append(ent.masked_preview)
        cursor = ent.end
    parts.append(text[cursor:])
    return "".join(parts)


def extract_ocr_text_safe(
    file_bytes: bytes | None,
    content_type: str,
    *,
    max_bytes: int = _OCR_MAX_BYTES,
) -> OcrExtractionResult:
    """Isolated OCR helper enforcing MIME allowlist, size limit, and explicit unknown fallback."""
    if not file_bytes:
        return OcrExtractionResult(status="unknown", note="No file bytes supplied for OCR.")

    mime = content_type.split(";")[0].strip().lower()
    if mime not in _OCR_ALLOWED_MIMES:
        return OcrExtractionResult(
            status="unknown",
            note=f"Unsupported MIME type for OCR: '{mime}'.",
        )
    if len(file_bytes) > max_bytes:
        return OcrExtractionResult(
            status="unknown",
            note=f"OCR input exceeds maximum size limit ({max_bytes // (1024 * 1024)} MB).",
        )

    if mime == "application/pdf":
        try:
            import fitz  # type: ignore[import-not-found]

            doc = fitz.open(stream=file_bytes, filetype="pdf")
            try:
                text = "\n".join(page.get_text("text") for page in doc).strip()
            finally:
                doc.close()
            if not text:
                return OcrExtractionResult(
                    status="unknown",
                    note="PDF contained no readable embedded text (OCR fallback unavailable).",
                )
            return OcrExtractionResult(status="ok", extracted_text=text, note="Extracted via PyMuPDF.")
        except Exception as exc:  # noqa: BLE001
            return OcrExtractionResult(
                status="unknown",
                note=f"PDF OCR unavailable ({type(exc).__name__}).",
            )

    try:
        from io import BytesIO

        import pytesseract  # type: ignore[import-not-found]
        from PIL import Image  # type: ignore[import-not-found]

        img = Image.open(BytesIO(file_bytes))
        text = str(pytesseract.image_to_string(img)).strip()
        if not text:
            return OcrExtractionResult(
                status="unknown",
                note="OCR produced empty or unreadable text.",
            )
        return OcrExtractionResult(status="ok", extracted_text=text, note="Extracted via Tesseract OCR.")
    except Exception as exc:  # noqa: BLE001
        return OcrExtractionResult(
            status="unknown",
            note=f"Image OCR unavailable ({type(exc).__name__}).",
        )
