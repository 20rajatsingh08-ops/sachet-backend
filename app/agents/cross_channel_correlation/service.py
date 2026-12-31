"""Service layer for Agent 8 (Cross-Channel Correlation): pruning, clustering, and persistence."""

from __future__ import annotations

from collections.abc import Sequence
from datetime import datetime, timezone

from app.agents.cross_channel_correlation.schemas import (
    POSSIBLE_RELATIONSHIP_NOTE,
    CorrelationCandidate,
    CorrelationCluster,
    CorrelationFindingOutput,
)
from app.agents.cross_channel_correlation.tools import (
    CorrelationRepositoryProtocol,
    build_correlation_graph,
    summarize_shared_indicators,
)
from app.agents.orchestrator.schemas import EvidenceItem


class CrossChannelCorrelationService:
    """Computes bounded correlation edges, prunes weak noise, and saves correlations rows."""

    def analyze(
        self,
        *,
        user_id: str,
        task_id: str,
        candidates: Sequence[CorrelationCandidate] | None = None,
        repo: CorrelationRepositoryProtocol | None = None,
        max_time_window_hours: float = 168.0,
        min_edge_confidence: float = 25.0,
        require_cross_platform: bool = False,
    ) -> CorrelationFindingOutput:
        # Enforce user scoping even if caller passes a mixed candidate list.
        source_candidates = (
            repo.load_candidates(user_id)
            if (candidates is None and repo is not None)
            else [c for c in (candidates or ()) if c.user_id == user_id]
        )

        if len(source_candidates) < 2:
            return CorrelationFindingOutput(
                status="unknown",
                risk_signal=None,
                confidence=None,
                unknowns=["Fewer than 2 user-scoped scans available for cross-channel correlation."],
                limitations=[POSSIBLE_RELATIONSHIP_NOTE],
                summary="Insufficient scan history to evaluate cross-channel relationships.",
            )

        nodes, raw_edges, components = build_correlation_graph(
            source_candidates,
            max_time_window_hours=max_time_window_hours,
        )
        kept_edges = [e for e in raw_edges if e.confidence >= min_edge_confidence]
        matched_platforms, shared_indicator_records = summarize_shared_indicators(
            source_candidates
        )

        if require_cross_platform and len(matched_platforms) < 2:
            return CorrelationFindingOutput(
                status="unknown",
                nodes=nodes,
                edges=[],
                clusters=[],
                matched_platforms=[],
                shared_indicators=[],
                relationship_confidence=None,
                supporting_evidence=[],
                risk_signal=None,
                confidence=None,
                unknowns=[
                    "Indicators appeared on a single channel only; no cross-channel overlap detected."
                ],
                limitations=[POSSIBLE_RELATIONSHIP_NOTE],
                summary="Single-channel activity only; no cross-channel relationship established.",
            )

        if not kept_edges:
            return CorrelationFindingOutput(
                status="unknown",
                nodes=nodes,
                edges=[],
                clusters=[],
                risk_signal=None,
                confidence=None,
                unknowns=["No shared indicators exceeded confidence threshold within time window."],
                limitations=[POSSIBLE_RELATIONSHIP_NOTE],
                summary="No meaningful cross-channel relationships detected (preserved as unknown).",
            )

        clusters: list[CorrelationCluster] = []
        evidence: list[EvidenceItem] = []
        persisted_rows: list[dict[str, object]] = []
        now_iso = datetime.now(timezone.utc).isoformat()

        for idx, scan_ids in enumerate(components, start=1):
            if len(scan_ids) < 2:
                continue
            shared_types = sorted({e.relation_type for e in kept_edges})
            max_conf = max(e.confidence for e in kept_edges)
            cluster_id = f"clu-{task_id}-{idx}"
            clusters.append(
                CorrelationCluster(
                    cluster_id=cluster_id,
                    scan_ids=scan_ids,
                    shared_indicators=shared_types,
                    relationship_label="possible_relationship",
                    max_edge_confidence=max_conf,
                    note=POSSIBLE_RELATIONSHIP_NOTE,
                )
            )
            evidence.append(
                EvidenceItem(
                    id=f"ev-{cluster_id}",
                    label=f"Possible relationship across {len(scan_ids)} scans",
                    detail=(
                        f"Shared signal types: {', '.join(shared_types)} "
                        f"(max confidence={max_conf}). {POSSIBLE_RELATIONSHIP_NOTE}"
                    ),
                    severity="medium" if max_conf < 70 else "high",
                    source="AG-08",
                    reliability="B",
                )
            )

        for e in kept_edges:
            persisted_rows.append(
                {
                    "user_id": user_id,
                    "task_id": task_id,
                    "relation_type": e.relation_type,
                    "summary": (
                        f"Possible relationship ({e.relation_type}) within {e.time_window_hours}h "
                        f"(confidence={e.confidence})."
                    ),
                    "weight": e.weight,
                    "created_at": now_iso,
                }
            )

        if repo is not None and persisted_rows:
            repo.save_correlations(user_id, persisted_rows)

        peak_conf = max(e.confidence for e in kept_edges)
        risk_signal = round(min(85.0, 28.0 + peak_conf * 0.55 + len(kept_edges) * 4.0), 1)
        supporting_evidence = [
            f"{rec.type} ({rec.masked_preview}) observed {rec.occurrence_count}x across {', '.join(rec.platforms)}"
            for rec in shared_indicator_records
        ]
        return CorrelationFindingOutput(
            status="complete",
            nodes=nodes,
            edges=kept_edges,
            clusters=clusters,
            matched_platforms=matched_platforms,
            shared_indicators=shared_indicator_records,
            relationship_label="possible_relationship",
            relationship_confidence=peak_conf,
            supporting_evidence=supporting_evidence,
            risk_signal=risk_signal,
            confidence=peak_conf,
            evidence_citations=evidence,
            unknowns=[POSSIBLE_RELATIONSHIP_NOTE],
            limitations=[POSSIBLE_RELATIONSHIP_NOTE],
            summary=(
                f"Identified {len(kept_edges)} possible relationship edge(s) across "
                f"{len(matched_platforms)} platform(s) (never automatic campaign attribution)."
            ),
        )
