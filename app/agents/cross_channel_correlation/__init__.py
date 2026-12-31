"""Agent 8 (Cross-Channel Correlation / AG-08) — Phase 1 package."""

from app.agents.cross_channel_correlation.agent import (
    CrossChannelCorrelationAgent,
    as_langgraph_node,
    extract_candidate_from_state,
    run_cross_channel_correlation_agent,
)
from app.agents.cross_channel_correlation.schemas import (
    POSSIBLE_RELATIONSHIP_NOTE,
    CorrelationCandidate,
    CorrelationCluster,
    CorrelationEdge,
    CorrelationFindingOutput,
    CorrelationNode,
    NodeKind,
)
from app.agents.cross_channel_correlation.service import CrossChannelCorrelationService
from app.agents.cross_channel_correlation.tools import (
    MAX_EDGE_CONFIDENCE,
    CorrelationRepositoryProtocol,
    InMemoryCorrelationRepository,
    PostgresCorrelationLoader,
    build_correlation_graph,
    normalize_phone,
    time_window_decay,
)

__all__ = [
    "MAX_EDGE_CONFIDENCE",
    "POSSIBLE_RELATIONSHIP_NOTE",
    "CorrelationCandidate",
    "CorrelationCluster",
    "CorrelationEdge",
    "CorrelationFindingOutput",
    "CorrelationNode",
    "CorrelationRepositoryProtocol",
    "CrossChannelCorrelationService",
    "InMemoryCorrelationRepository",
    "NodeKind",
    "PostgresCorrelationLoader",
    "build_correlation_graph",
    "extract_candidate_from_state",
    "normalize_phone",
    "run_cross_channel_correlation_agent",
    "time_window_decay",
    "CrossChannelCorrelationAgent",
    "as_langgraph_node",
]
