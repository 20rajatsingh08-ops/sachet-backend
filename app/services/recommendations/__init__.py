"""Website & AI Alternative Recommendation Engine package."""

from app.services.recommendations.ai_alternatives import (
    AiAlternativeBundle,
    AiAlternativeRequest,
    AiPolicyComparisonRow,
    RedactedPromptHandoff,
    SensitivityTier,
    recommend_ai_alternatives,
)
from app.services.recommendations.registry import (
    AI_ALTERNATIVES_REGISTRY,
    OFFICIAL_RECOMMENDATION_DOMAINS,
    REGISTRY_LAST_REVIEWED_AT,
    REGISTRY_VERSION,
    WEBSITE_ALTERNATIVES_REGISTRY,
)
from app.services.recommendations.schemas import (
    HTTPS_NOT_TRUST_NOTE,
    NO_100_SAFE_AI_NOTE,
    AiAlternativeOption,
    AlternativeEvidence,
    RecommendationResult,
    WebsiteAlternativeOption,
    WebsitePurposeCategory,
)
from app.services.recommendations.tools import (
    AllowlistViolationError,
    RecommendationRuleError,
    enforce_recommendation_guardrails,
    filter_verified_ai_alternatives,
    filter_verified_website_alternatives,
    verify_official_url,
)
from app.services.recommendations.website_alternatives import (
    WebsiteComparisonSummary,
    classify_website_purpose,
    recommend_website_alternatives,
)

__all__ = [
    "AI_ALTERNATIVES_REGISTRY",
    "HTTPS_NOT_TRUST_NOTE",
    "NO_100_SAFE_AI_NOTE",
    "OFFICIAL_RECOMMENDATION_DOMAINS",
    "REGISTRY_LAST_REVIEWED_AT",
    "REGISTRY_VERSION",
    "WEBSITE_ALTERNATIVES_REGISTRY",
    "AiAlternativeBundle",
    "AiAlternativeOption",
    "AiAlternativeRequest",
    "AiPolicyComparisonRow",
    "AllowlistViolationError",
    "AlternativeEvidence",
    "RecommendationResult",
    "RecommendationRuleError",
    "RedactedPromptHandoff",
    "SensitivityTier",
    "WebsiteAlternativeOption",
    "WebsiteComparisonSummary",
    "WebsitePurposeCategory",
    "classify_website_purpose",
    "enforce_recommendation_guardrails",
    "filter_verified_ai_alternatives",
    "filter_verified_website_alternatives",
    "recommend_ai_alternatives",
    "recommend_website_alternatives",
    "verify_official_url",
]
