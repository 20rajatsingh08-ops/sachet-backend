"""Immutable append-only audit log repository (zero secret storage)."""

from __future__ import annotations

import uuid
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.logging import scrub_value
from app.database.models import AuditLogModel


class AuditRepository:
    """Append-only writer and user-scoped reader for audit_logs."""

    def __init__(self, session: AsyncSession, user_id: uuid.UUID | None) -> None:
        self.session = session
        self.user_id = user_id

    async def record(
        self,
        *,
        action: str,
        resource_type: str,
        resource_id: str | None = None,
        request_id: str | None = None,
        metadata: dict[str, Any] | None = None,
    ) -> AuditLogModel:
        sanitized_meta = scrub_value(metadata or {})
        entry = AuditLogModel(
            user_id=self.user_id,
            action=action,
            resource_type=resource_type,
            resource_id=resource_id,
            request_id=request_id,
            metadata_json=sanitized_meta if isinstance(sanitized_meta, dict) else {},
        )
        self.session.add(entry)
        await self.session.flush()
        return entry

    async def list_own(self, *, limit: int = 50) -> list[AuditLogModel]:
        if self.user_id is None:
            return []
        stmt = (
            select(AuditLogModel)
            .where(AuditLogModel.user_id == self.user_id)
            .order_by(AuditLogModel.created_at.desc())
            .limit(max(1, min(limit, 200)))
        )
        result = await self.session.execute(stmt)
        return list(result.scalars().all())
