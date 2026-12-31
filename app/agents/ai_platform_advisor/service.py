"""Service layer for Agent 6: policy comparison, consumer-vs-enterprise rules, and alternatives."""

from __future__ import annotations

from collections.abc import Mapping
from datetime import datetime, timezone

from app.agents.ai_platform_advisor.schemas import (
    NEVER_100_SAFE_NOTE,
    AdvisorFindingOutput,
    PlatformPolicyQuery,
    PolicyClauseEvidence,
    PolicyDiff,
)
from app.agents.ai_platform_advisor.tools import (
    DEFAULT_POLICY_SNAPSHOTS,
    PolicySnapshot,
    retrieve_policy_clauses,
)
from app.agents.orchestrator.schemas import EvidenceItem
from app.repositories.policy_repo import PolicyChunkStore


def resolve_policy_snapshot(
    platform_name: str,
    snapshots: Mapping[str, PolicySnapshot],
) -> PolicySnapshot | None:
    key = platform_name.strip().lower()
    if key in snapshots:
        return snapshots[key]
    for snap in snapshots.values():
        if key in snap.platform_id.lower() or key in snap.name.lower():
            return snap
    return None


def diff_policies(primary: PolicySnapshot, comparison: PolicySnapshot) -> list[PolicyDiff]:
    """Compare retention, training, opt-out, deletion, uploaded files, and tier."""
    dimensions = (
        ("tier", primary.tier, comparison.tier),
        ("data_retention", primary.data_retention, comparison.data_retention),
        ("training_usage", primary.training_usage, comparison.training_usage),
        ("opt_out_controls", primary.opt_out_controls, comparison.opt_out_controls),
        ("deletion_policy", primary.deletion_policy, comparison.deletion_policy),
        ("uploaded_file_handling", primary.uploaded_file_handling, comparison.uploaded_file_handling),
    )
    safer_name = primary.name if primary.risk_baseline <= comparison.risk_baseline else comparison.name
    return [
        PolicyDiff(
            dimension=dim,
            primary_value=p_val,
            comparison_value=c_val,
            safer_choice_note=f"Lower-risk snapshot on current rules: '{safer_name}' ({NEVER_100_SAFE_NOTE})",
        )
        for dim, p_val, c_val in dimensions
    ]


class AiPlatformAdvisorService:
    """Evaluates official policy snapshots + pgvector clauses without claiming 100% safety."""

    def __init__(
        self,
        *,
        snapshots: Mapping[str, PolicySnapshot] | None = None,
        chunk_store: PolicyChunkStore | None = None,
    ) -> None:
        self._snapshots: dict[str, PolicySnapshot] = dict(snapshots or DEFAULT_POLICY_SNAPSHOTS)
        self._chunk_store = chunk_store

    def analyze(self, query: PlatformPolicyQuery) -> AdvisorFindingOutput:
        snap = resolve_policy_snapshot(query.platform_name, self._snapshots)
        unknowns: list[str] = []
        limitations: list[str] = [NEVER_100_SAFE_NOTE]

        clauses: list[PolicyClauseEvidence] = retrieve_policy_clauses(
            f"{query.platform_name} {query.task_summary} retention training opt-out deletion",
            chunk_store=self._chunk_store,
            platform_id=snap.platform_id if snap else None,
        )

        if snap is None and not clauses:
            return AdvisorFindingOutput(
                status="unknown",
                platform_name=query.platform_name,
                tier=query.tier,
                never_100_percent_safe=True,
                policy_evidence=[],
                recommended_alternatives=[
                    "Prefer redacted prompts via Privacy Guardian (AG-10).",
                    "Consider an audited zero-retention enterprise API or local open-weight model.",
                ],
                risk_signal=None,
                confidence=None,
                unknowns=[
                    f"No source-dated policy snapshot or pgvector clauses found for '{query.platform_name}'."
                ],
                limitations=limitations,
                summary=f"Policy status for '{query.platform_name}' is unknown (no verified source).",
            )

        if snap is None:
            return AdvisorFindingOutput(
                status="complete",
                platform_name=query.platform_name,
                tier=query.tier,
                never_100_percent_safe=True,
                policy_evidence=clauses,
                recommended_alternatives=["Verify official vendor DPA terms directly before uploading files."],
                risk_signal=50.0,
                confidence=62.0,
                unknowns=["Structured tier snapshot unavailable; grounded on retrieved clauses only."],
                limitations=limitations,
                summary=f"Retrieved {len(clauses)} policy clause(s) for '{query.platform_name}'.",
            )

        score = snap.risk_baseline
        if query.data_sensitivity in {"high", "restricted"} and query.tier == "consumer":
            score += 24.0
            unknowns.append("Sensitive/restricted data on a consumer tier increases retention/training exposure.")
        if snap.source_date == "unverified":
            unknowns.append("Policy source date is unverified; treat terms as unknown.")
        if snap.limitations not in limitations:
            limitations.append(snap.limitations)

        diffs: list[PolicyDiff] = []
        if query.compare_with:
            comp = resolve_policy_snapshot(query.compare_with, self._snapshots)
            if comp is not None:
                diffs = diff_policies(snap, comp)
            else:
                unknowns.append(f"Comparison platform '{query.compare_with}' has no verified policy snapshot.")

        if not clauses:
            clauses.append(
                PolicyClauseEvidence(
                    chunk_id=f"{snap.platform_id}:snapshot",
                    platform_id=snap.platform_id,
                    topic="retention_training_snapshot",
                    snippet=f"{snap.data_retention} {snap.training_usage}",
                    source_url=snap.source_url,
                    retrieved_at=datetime.now(timezone.utc).isoformat(),
                    source_date=snap.source_date,
                    score=1.0,
                    limitations=snap.limitations,
                )
            )

        evidence = [
            EvidenceItem(
                id=f"ev-{query.task_id}-{c.chunk_id}",
                label=f"{snap.name} ({c.source_date})",
                detail=f"{c.snippet} [source_date={c.source_date}]",
                severity="high" if score >= 70 else ("medium" if score >= 40 else "low"),
                source="AG-08",
                reliability="B" if snap.source_date != "unverified" else "C",
            )
            for c in clauses[:3]
        ]

        alternatives: list[str] = [
            "Always redact secrets and PII with Privacy Guardian (AG-10) before sending prompts."
        ]
        if query.tier == "consumer" or snap.risk_baseline >= 50.0:
            alternatives.append("Use an enterprise zero-retention API or local open-weight model for sensitive work.")

        return AdvisorFindingOutput(
            status="complete",
            platform_name=snap.name,
            tier=query.tier,
            never_100_percent_safe=True,
            policy_evidence=clauses,
            diffs=diffs,
            recommended_alternatives=alternatives,
            risk_signal=round(min(100.0, score), 1),
            confidence=78.0 if snap.source_date != "unverified" else 50.0,
            evidence_citations=evidence,
            unknowns=unknowns,
            limitations=limitations,
            summary=(
                f"Evaluated '{snap.name}' ({snap.source_date}, tier={query.tier}) for "
                f"sensitivity='{query.data_sensitivity}'. {NEVER_100_SAFE_NOTE}"
            ),
        )
