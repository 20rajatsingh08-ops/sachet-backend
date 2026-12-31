"""Deterministic tabular ML feature pipeline with LightGBM/XGBoost loader + heuristic fallback."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any

from app.agents.url_intelligence.schemas import UrlFindingOutput

FEATURE_ORDER: tuple[str, ...] = (
    "url_length",
    "subdomain_depth",
    "uses_https",
    "has_punycode",
    "has_mixed_script",
    "has_ip_literal",
    "has_suspicious_tld",
    "has_at_symbol",
    "query_secrets_redacted",
    "redirect_count",
    "cross_domain_redirect_count",
    "has_password_input",
    "form_action_count",
    "external_script_count",
    "domain_age_known",
    "is_new_domain_lt_30d",
    "dns_available",
)


@dataclass(frozen=True)
class ModelScoreResult:
    score: float
    model_backend: str
    is_calibrated: bool
    feature_vector: dict[str, float]


def extract_url_ml_features(output: UrlFindingOutput) -> dict[str, float]:
    """Build deterministic tabular features for LightGBM/XGBoost or heuristic scoring."""
    b = output.behavior
    hops = output.redirect_chain
    cross_domain = sum(1 for h in hops if h.is_cross_domain)
    age_days = output.rdap.domain_age_days

    return {
        "url_length": float(len(output.normalized_url)),
        "subdomain_depth": float(b.subdomain_depth),
        "uses_https": 1.0 if b.uses_https else 0.0,
        "has_punycode": 1.0 if b.has_punycode else 0.0,
        "has_mixed_script": 1.0 if b.has_mixed_script else 0.0,
        "has_ip_literal": 1.0 if b.has_ip_literal else 0.0,
        "has_suspicious_tld": 1.0 if b.has_suspicious_tld else 0.0,
        "has_at_symbol": 1.0 if b.has_at_symbol else 0.0,
        "query_secrets_redacted": float(b.query_secrets_redacted),
        "redirect_count": float(len(hops)),
        "cross_domain_redirect_count": float(cross_domain),
        "has_password_input": 1.0 if b.has_password_input else 0.0,
        "form_action_count": float(len(b.form_actions)),
        "external_script_count": float(len(b.external_script_hosts)),
        "domain_age_known": 1.0 if age_days is not None else 0.0,
        "is_new_domain_lt_30d": 1.0 if (age_days is not None and age_days < 30) else 0.0,
        "dns_available": 1.0 if output.dns.status in {"ok", "partial"} else 0.0,
    }


def score_features_heuristic(features: dict[str, float]) -> float:
    """Deterministic uncalibrated rule scorer used when no trained artifact is present.

    NOTE: `uses_https` intentionally does NOT subtract risk because HTTPS alone != safe.
    """
    score = 8.0
    score += 32.0 * features["has_punycode"]
    score += 30.0 * features["has_mixed_script"]
    score += 24.0 * features["has_at_symbol"]
    score += 20.0 * features["has_ip_literal"]
    score += 14.0 * features["has_suspicious_tld"]
    score += min(12.0, 4.0 * max(0.0, features["subdomain_depth"] - 1.0))
    score += min(18.0, 6.0 * features["cross_domain_redirect_count"])
    score += min(12.0, 4.0 * max(0.0, features["redirect_count"] - 1.0))
    score += 22.0 * features["is_new_domain_lt_30d"]
    if features["has_password_input"] > 0 and features["uses_https"] == 0:
        score += 28.0
    elif features["has_password_input"] > 0 and features["cross_domain_redirect_count"] > 0:
        score += 16.0
    return round(min(100.0, max(0.0, score)), 1)


class UrlRiskModelScorer:
    """Loads optional LightGBM/XGBoost artifact (.bin/.json/.txt) with heuristic fallback."""

    def __init__(self, model_path: str | Path | None = None) -> None:
        self._model_path = Path(model_path) if model_path else None
        self._model: Any = None
        self._backend = "heuristic_fallback"
        self._try_load()

    @property
    def backend(self) -> str:
        return self._backend

    def _try_load(self) -> None:
        if self._model_path is None or not self._model_path.is_file():
            self._backend = "heuristic_fallback"
            return

        suffix = self._model_path.suffix.lower()
        if suffix == ".json":
            try:
                import xgboost as xgb  # type: ignore[import-not-found]

                booster = xgb.Booster()
                booster.load_model(str(self._model_path))
                self._model = booster
                self._backend = "xgboost"
                return
            except Exception:  # noqa: BLE001
                pass

        if suffix in {".txt", ".bin"}:
            try:
                import lightgbm as lgb  # type: ignore[import-not-found]

                self._model = lgb.Booster(model_file=str(self._model_path))
                self._backend = "lightgbm"
                return
            except Exception:  # noqa: BLE001
                pass

        self._model = None
        self._backend = "heuristic_fallback"

    def score(self, output: UrlFindingOutput) -> ModelScoreResult:
        features = extract_url_ml_features(output)
        vector = [features[name] for name in FEATURE_ORDER]

        if self._model is not None and self._backend == "lightgbm":
            try:
                raw = float(self._model.predict([vector])[0])
                pct = raw * 100.0 if 0.0 <= raw <= 1.0 else raw
                return ModelScoreResult(
                    score=round(min(100.0, max(0.0, pct)), 1),
                    model_backend="lightgbm",
                    is_calibrated=False,
                    feature_vector=features,
                )
            except Exception:  # noqa: BLE001
                pass

        if self._model is not None and self._backend == "xgboost":
            try:
                import xgboost as xgb  # type: ignore[import-not-found]

                dmat = xgb.DMatrix([vector], feature_names=list(FEATURE_ORDER))
                raw = float(self._model.predict(dmat)[0])
                pct = raw * 100.0 if 0.0 <= raw <= 1.0 else raw
                return ModelScoreResult(
                    score=round(min(100.0, max(0.0, pct)), 1),
                    model_backend="xgboost",
                    is_calibrated=False,
                    feature_vector=features,
                )
            except Exception:  # noqa: BLE001
                pass

        return ModelScoreResult(
            score=score_features_heuristic(features),
            model_backend="heuristic_fallback",
            is_calibrated=False,
            feature_vector=features,
        )
