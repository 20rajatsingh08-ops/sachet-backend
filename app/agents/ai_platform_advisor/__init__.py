"""Agent 6 (AI Platform Privacy Advisor) — Phase 1 package."""

from app.agents.ai_platform_advisor.agent import (
    AiPlatformAdvisorAgent,
    InMemoryPolicyComparisonRepository,
    PolicyComparisonRepositoryProtocol,
    as_langgraph_node,
    run_ai_platform_advisor_agent,
)
from app.agents.ai_platform_advisor.schemas import (
    NEVER_100_SAFE_NOTE,
    AdvisorFindingOutput,
    DataSensitivity,
    PlatformPolicyQuery,
    PlatformTier,
    PolicyClauseEvidence,
    PolicyDiff,
)
from app.agents.ai_platform_advisor.service import (
    AiPlatformAdvisorService,
    diff_policies,
    resolve_policy_snapshot,
)
from app.agents.ai_platform_advisor.tools import (
    DEFAULT_POLICY_SNAPSHOTS,
    PolicySnapshot,
    fetch_and_parse_official_policy,
    retrieve_policy_clauses,
)

__all__ = [
    "DEFAULT_POLICY_SNAPSHOTS",
    "NEVER_100_SAFE_NOTE",
    "AdvisorFindingOutput",
    "AiPlatformAdvisorAgent",
    "AiPlatformAdvisorService",
    "DataSensitivity",
    "InMemoryPolicyComparisonRepository",
    "PlatformPolicyQuery",
    "PlatformTier",
    "PolicyClauseEvidence",
    "PolicyComparisonRepositoryProtocol",
    "PolicyDiff",
    "PolicySnapshot",
    "as_langgraph_node",
    "diff_policies",
    "fetch_and_parse_official_policy",
    "resolve_policy_snapshot",
    "retrieve_policy_clauses",
    "run_ai_platform_advisor_agent",
]
