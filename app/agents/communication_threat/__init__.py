"""Agent 2 (Communication Threat Detection) — Phase 1 package."""

from app.agents.communication_threat.agent import (
    CommunicationThreatAgent,
    as_langgraph_node,
    run_communication_threat_agent,
)
from app.agents.communication_threat.nlp_classifier import (
    NlpClassificationResult,
    NlpEntitySummary,
    TransformerCommsClassifier,
    extract_nlp_entities,
)
from app.agents.communication_threat.schemas import (
    AUTH_EVIDENCE_ONLY_NOTE,
    NO_E2EE_ACCESS_NOTE,
    AuthOutcome,
    AuthSignal,
    ChannelKind,
    CommunicationFindingOutput,
    CommunicationInput,
    CueMatch,
    ExtractedUrl,
)
from app.agents.communication_threat.service import CommunicationThreatService
from app.agents.communication_threat.tools import (
    defang_url,
    detect_communication_cues,
    extract_urls_safe,
    parse_auth_headers,
)

__all__ = [
    "AUTH_EVIDENCE_ONLY_NOTE",
    "NO_E2EE_ACCESS_NOTE",
    "AuthOutcome",
    "AuthSignal",
    "ChannelKind",
    "CommunicationFindingOutput",
    "CommunicationInput",
    "CommunicationThreatAgent",
    "CommunicationThreatService",
    "CueMatch",
    "ExtractedUrl",
    "NlpClassificationResult",
    "NlpEntitySummary",
    "TransformerCommsClassifier",
    "as_langgraph_node",
    "defang_url",
    "detect_communication_cues",
    "extract_nlp_entities",
    "extract_urls_safe",
    "parse_auth_headers",
    "run_communication_threat_agent",
]
