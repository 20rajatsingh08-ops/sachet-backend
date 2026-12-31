"""Lazy-loaded spaCy + Hugging Face transformer hook with deterministic lexical fallback."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

_MONEY_RE = re.compile(r"(?:\$|€|£|₹|inr|usd)\s?\d[\d,]*(?:\.\d{2})?", re.IGNORECASE)
_DEADLINE_RE = re.compile(
    r"\b(?:today|tonight|within\s+\d+\s+(?:hour|minute)s?|by\s+eod|before\s+midnight)\b",
    re.IGNORECASE,
)
_ACTION_VERB_RE = re.compile(
    r"\b(?:click|tap|send|wire|transfer|verify|confirm|reset|unlock|claim|pay)\b",
    re.IGNORECASE,
)

_HIGH_RISK_LEXICON: tuple[tuple[str, float], ...] = (
    ("verify your account", 24.0),
    ("account suspended", 24.0),
    ("password", 16.0),
    ("otp", 20.0),
    ("gift card", 24.0),
    ("wire transfer", 24.0),
    ("upi", 18.0),
    ("final notice", 18.0),
    ("immediately", 12.0),
    ("urgent", 12.0),
    ("customs fee", 20.0),
    ("crypto", 16.0),
)


@dataclass(frozen=True)
class NlpEntitySummary:
    backend: str
    money_mentions: list[str] = field(default_factory=list)
    deadline_mentions: list[str] = field(default_factory=list)
    action_verbs: list[str] = field(default_factory=list)
    named_entities: list[str] = field(default_factory=list)


@dataclass(frozen=True)
class NlpClassificationResult:
    score: float
    model_backend: str
    is_calibrated: bool
    entities: NlpEntitySummary


def extract_nlp_entities(sanitized_text: str) -> NlpEntitySummary:
    """Extract entities using spaCy when installed, else deterministic lexical cues."""
    money = _MONEY_RE.findall(sanitized_text)[:10]
    deadlines = _DEADLINE_RE.findall(sanitized_text)[:10]
    verbs = list(dict.fromkeys(v.lower() for v in _ACTION_VERB_RE.findall(sanitized_text)))[:10]

    try:
        import spacy  # type: ignore[import-not-found]

        nlp = spacy.load("en_core_web_sm")
        doc = nlp(sanitized_text[:4000])
        ents = [f"{ent.label_}:{ent.text}" for ent in doc.ents if ent.label_ in {"ORG", "PERSON", "MONEY", "DATE"}][:15]
        return NlpEntitySummary(
            backend="spacy",
            money_mentions=money,
            deadline_mentions=deadlines,
            action_verbs=verbs,
            named_entities=ents,
        )
    except Exception:  # noqa: BLE001
        return NlpEntitySummary(
            backend="lexical_fallback",
            money_mentions=money,
            deadline_mentions=deadlines,
            action_verbs=verbs,
            named_entities=[],
        )


def _lexical_risk_score(sanitized_text: str, entities: NlpEntitySummary) -> float:
    lower = sanitized_text.lower()
    score = 6.0
    for phrase, weight in _HIGH_RISK_LEXICON:
        if phrase in lower:
            score += weight
    if entities.money_mentions and entities.action_verbs:
        score += 14.0
    if entities.deadline_mentions and entities.action_verbs:
        score += 12.0
    return round(min(100.0, max(0.0, score)), 1)


class TransformerCommsClassifier:
    """Lazy-loads DistilBERT/DeBERTa sequence classifier with lexical rule fallback."""

    def __init__(self, model_name_or_path: str | None = None) -> None:
        self._model_ref = model_name_or_path
        self._pipeline: Any = None
        self._backend = "lexical_fallback"
        self._loaded = False

    @property
    def backend(self) -> str:
        return self._backend

    def _ensure_loaded(self) -> None:
        if self._loaded:
            return
        self._loaded = True
        if not self._model_ref:
            self._backend = "lexical_fallback"
            return

        try:
            from transformers import pipeline  # type: ignore[import-not-found]

            self._pipeline = pipeline(
                "text-classification",
                model=self._model_ref,
                truncation=True,
                max_length=512,
            )
            self._backend = f"transformers:{self._model_ref}"
        except Exception:  # noqa: BLE001
            self._pipeline = None
            self._backend = "lexical_fallback"

    def score(self, sanitized_text: str) -> NlpClassificationResult:
        self._ensure_loaded()
        entities = extract_nlp_entities(sanitized_text)

        if self._pipeline is not None:
            try:
                out = self._pipeline(sanitized_text[:2000])
                if isinstance(out, list) and out:
                    top = out[0]
                    label = str(top.get("label", "")).lower()
                    prob = float(top.get("score", 0.5))
                    risk_prob = prob if any(t in label for t in ("phish", "spam", "scam", "label_1")) else (1.0 - prob)
                    return NlpClassificationResult(
                        score=round(min(100.0, max(0.0, risk_prob * 100.0)), 1),
                        model_backend=self._backend,
                        is_calibrated=False,
                        entities=entities,
                    )
            except Exception:  # noqa: BLE001
                pass

        return NlpClassificationResult(
            score=_lexical_risk_score(sanitized_text, entities),
            model_backend="lexical_fallback",
            is_calibrated=False,
            entities=entities,
        )
