"""Master AI Orchestrator package (schemas, guardrails, and AG-01..AG-12 registry)."""

from app.agents.orchestrator.agent import (
    MasterOrchestrator,
    build_langgraph_orchestrator,
    classify_modality,
    classify_modality_deterministic,
    make_idempotent_run_id,
)
from app.agents.orchestrator.schemas import (
    AgentFinding,
    AgentStatus,
    ConfidenceBand,
    EvidenceItem,
    FinalReportPayload,
    InputModality,
    OrchestratorState,
    RiskLevel,
    RiskSummary,
    TrustStatus,
)
from app.agents.orchestrator.service import (
    AGENT_REGISTRY,
    AgentSpec,
    CostTier,
    can_run_agent,
    get_agent_spec,
    list_agents_for_modality,
    plan_pipeline,
)
from app.agents.orchestrator.tools import (
    SENSITIVE_ACTIONS,
    ExecutionGuard,
    HumanApprovalRequiredError,
    UnsafeNetworkError,
)

__all__ = [
    "AGENT_REGISTRY",
    "SENSITIVE_ACTIONS",
    "AgentFinding",
    "AgentSpec",
    "AgentStatus",
    "ConfidenceBand",
    "CostTier",
    "EvidenceItem",
    "ExecutionGuard",
    "FinalReportPayload",
    "HumanApprovalRequiredError",
    "InputModality",
    "MasterOrchestrator",
    "OrchestratorState",
    "RiskLevel",
    "RiskSummary",
    "TrustStatus",
    "UnsafeNetworkError",
    "build_langgraph_orchestrator",
    "can_run_agent",
    "classify_modality",
    "classify_modality_deterministic",
    "get_agent_spec",
    "list_agents_for_modality",
    "make_idempotent_run_id",
    "plan_pipeline",
]
