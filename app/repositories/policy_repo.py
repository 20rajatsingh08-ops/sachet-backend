"""AI platform policy repository backed by pgvector (plus in-memory mirror for dev/tests)."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from app.services.rag_ingestion import (
    NO_100_PERCENT_SAFE_NOTICE,
    PolicyChunk,
    cosine_similarity,
    embed_text_deterministic,
)


@dataclass(frozen=True)
class PolicyCitation:
    chunk_id: str
    platform_id: str
    name: str
    source_url: str
    source_date: str
    retrieved_at: str
    section_title: str
    snippet: str
    score: float
    limitations: str = NO_100_PERCENT_SAFE_NOTICE

    def to_dict(self) -> dict[str, Any]:
        return {
            "chunkId": self.chunk_id,
            "platformId": self.platform_id,
            "name": self.name,
            "sourceUrl": self.source_url,
            "sourceDate": self.source_date,
            "retrievedAt": self.retrieved_at,
            "sectionTitle": self.section_title,
            "snippet": self.snippet,
            "score": round(self.score, 4),
            "limitations": self.limitations,
            "notice": NO_100_PERCENT_SAFE_NOTICE,
        }


class PolicyChunkStore:
    """In-memory cosine-similarity store mirroring pgvector retrieval for dev/tests."""

    def __init__(self) -> None:
        self._chunks: dict[str, PolicyChunk] = {}

    def upsert_chunks(self, chunks: list[PolicyChunk]) -> int:
        for chunk in chunks:
            self._chunks[chunk.chunk_id] = chunk
        return len(chunks)

    def search(
        self,
        query: str,
        *,
        top_k: int = 3,
        platform_id: str | None = None,
        min_score: float = 0.0,
    ) -> list[PolicyCitation]:
        q_vec = embed_text_deterministic(query)
        scored: list[PolicyCitation] = []
        for chunk in self._chunks.values():
            if platform_id is not None and chunk.platform_id != platform_id:
                continue
            score = cosine_similarity(q_vec, chunk.embedding)
            if score < min_score:
                continue
            scored.append(
                PolicyCitation(
                    chunk_id=chunk.chunk_id,
                    platform_id=chunk.platform_id,
                    name=chunk.name,
                    source_url=chunk.source_url,
                    source_date=chunk.source_date,
                    retrieved_at=chunk.retrieved_at,
                    section_title=chunk.section_title,
                    snippet=chunk.content[:320],
                    score=score,
                    limitations=chunk.limitations,
                )
            )
        scored.sort(key=lambda item: item.score, reverse=True)
        return scored[: max(1, min(top_k, 10))]


class AiPlatformPolicyRepository:
    """Async SQLAlchemy repository executing pgvector cosine-distance retrieval."""

    def __init__(self, session: Any) -> None:
        self.session = session

    async def semantic_search(
        self,
        query_embedding: list[float],
        *,
        top_k: int = 3,
    ) -> list[PolicyCitation]:
        from sqlalchemy import select

        from app.database.models import AiPlatformPolicyModel

        distance_expr = AiPlatformPolicyModel.policy_embedding.cosine_distance(query_embedding)
        stmt = (
            select(AiPlatformPolicyModel, distance_expr.label("distance"))
            .where(AiPlatformPolicyModel.policy_embedding.is_not(None))
            .order_by(distance_expr.asc())
            .limit(max(1, min(top_k, 10)))
        )
        result = await self.session.execute(stmt)
        citations: list[PolicyCitation] = []
        for row, distance in result.all():
            similarity = max(0.0, min(1.0, 1.0 - float(distance)))
            details = row.policy_details or {}
            citations.append(
                PolicyCitation(
                    chunk_id=f"{row.id}:policy",
                    platform_id=row.id,
                    name=row.name,
                    source_url=str(details.get("source_url", "")),
                    source_date=row.source_date,
                    retrieved_at=str(details.get("retrieved_at", row.source_date)),
                    section_title=row.tier_summary,
                    snippet=str(details.get("summary", row.tier_summary))[:320],
                    score=similarity,
                    limitations=row.limitations or NO_100_PERCENT_SAFE_NOTICE,
                )
            )
        return citations


class AiPlatformComparisonRepository:
    """User-scoped (RLS-safe) persistence for ai_platform_comparisons snapshots."""

    def __init__(self, session: Any | None = None) -> None:
        self.session = session

    async def save_snapshot(
        self,
        *,
        user_id: str,
        task_kind: str,
        sensitivity_level: str,
        selected_policy_ids: list[str],
        summary_note: str,
    ) -> dict[str, Any]:
        import uuid
        from datetime import datetime, timezone

        from app.core.logging import scrub_text

        clean_user_id = str(user_id).strip()
        if not clean_user_id:
            raise ValueError("user_id is required for RLS-scoped comparison persistence.")

        safe_summary = scrub_text(summary_note)[:1000]
        clean_policy_ids = [str(pid)[:64] for pid in selected_policy_ids[:20]]
        now_iso = datetime.now(timezone.utc).isoformat()

        if self.session is None:
            return {
                "id": str(uuid.uuid4()),
                "user_id": clean_user_id,
                "task_kind": task_kind[:48],
                "sensitivity_level": sensitivity_level[:24],
                "selected_policy_ids": clean_policy_ids,
                "summary_note": safe_summary,
                "created_at": now_iso,
                "persisted_backend": "memory_fallback",
            }

        from app.database.models import AiPlatformComparisonModel

        try:
            uid = uuid.UUID(clean_user_id)
        except ValueError:
            uid = uuid.uuid5(uuid.NAMESPACE_URL, f"cyberguard-user:{clean_user_id}")

        row = AiPlatformComparisonModel(
            user_id=uid,
            task_kind=task_kind[:48],
            sensitivity_level=sensitivity_level[:24],
            selected_policy_ids=clean_policy_ids,
            summary_note=safe_summary,
        )
        self.session.add(row)
        await self.session.flush()
        return {
            "id": str(row.id),
            "user_id": str(row.user_id),
            "task_kind": row.task_kind,
            "sensitivity_level": row.sensitivity_level,
            "selected_policy_ids": list(row.selected_policy_ids),
            "summary_note": row.summary_note,
            "created_at": now_iso,
            "persisted_backend": "postgresql",
        }
