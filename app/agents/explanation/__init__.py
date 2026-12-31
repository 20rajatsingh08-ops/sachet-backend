"""Agent 10 (Explanation & Recommendation / AG-12) — Phase 1 package."""

from app.agents.explanation.agent import (
    ExplanationAgent,
    as_langgraph_node,
    run_explanation_agent,
)
from app.agents.explanation.schemas import (
    EXPLANATION_LIMITATION_NOTE,
    AlternativeOption,
    EvidenceCitation,
    ExplanationInput,
    ExplanationOutput,
)
from app.agents.explanation.service import ExplanationService
from app.agents.explanation.tools import (
    REPORT_STYLE_TOKENS,
    lookup_safer_alternatives,
    validate_and_filter_citations,
)

__all__ = [
    "EXPLANATION_LIMITATION_NOTE",
    "REPORT_STYLE_TOKENS",
    "AlternativeOption",
    "EvidenceCitation",
    "ExplanationAgent",
    "ExplanationInput",
    "ExplanationOutput",
    "ExplanationService",
    "as_langgraph_node",
    "lookup_safer_alternatives",
    "run_explanation_agent",
    "validate_and_filter_citations",
]
