"""Agent 3 (Digital Identity Protection / AG-09) — Phase 1 package."""

from app.agents.identity_protection.agent import (
    IdentityProtectionAgent,
    as_langgraph_node,
    run_identity_protection_agent,
)
from app.agents.identity_protection.schemas import (
    ANONYMITY_REFUSAL_NOTE,
    IDENTITY_LIMITATION_NOTE,
    DomainVerificationMeta,
    HeaderMismatch,
    IdentityCheckInput,
    IdentityFindingOutput,
    SimilarityMatch,
)
from app.agents.identity_protection.service import IdentityProtectionService
from app.agents.identity_protection.tools import (
    DEFAULT_BRAND_ALLOWLIST,
    check_anonymity_guard,
    compare_against_allowlist,
    detect_header_mismatches,
    extract_domain_from_email,
    jaro_winkler_similarity,
    levenshtein_distance,
    normalize_confusables,
    verify_domain_dns_rdap,
)

__all__ = [
    "ANONYMITY_REFUSAL_NOTE",
    "DEFAULT_BRAND_ALLOWLIST",
    "IDENTITY_LIMITATION_NOTE",
    "DomainVerificationMeta",
    "HeaderMismatch",
    "IdentityCheckInput",
    "IdentityFindingOutput",
    "IdentityProtectionAgent",
    "IdentityProtectionService",
    "SimilarityMatch",
    "as_langgraph_node",
    "check_anonymity_guard",
    "compare_against_allowlist",
    "detect_header_mismatches",
    "extract_domain_from_email",
    "jaro_winkler_similarity",
    "levenshtein_distance",
    "normalize_confusables",
    "run_identity_protection_agent",
    "verify_domain_dns_rdap",
]
