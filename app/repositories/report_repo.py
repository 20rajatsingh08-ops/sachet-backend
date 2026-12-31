"""User-scoped security report repository."""

from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone

from sqlalchemy import delete

from app.database.models import SecurityReportModel
from app.repositories.base import UserScopedRepository


class ReportRepository(UserScopedRepository[SecurityReportModel]):
    model = SecurityReportModel

    async def list_by_risk(
        self, risk_level: str, *, limit: int = 50
    ) -> list[SecurityReportModel]:
        stmt = (
            self.scoped_select()
            .where(SecurityReportModel.risk_level == risk_level)
            .order_by(SecurityReportModel.created_at.desc())
            .limit(max(1, min(limit, 200)))
        )
        result = await self.session.execute(stmt)
        return list(result.scalars().all())

    async def delete_expired(self, retention_days: int) -> int:
        if retention_days < 0:
            return 0
        cutoff = datetime.now(timezone.utc) - timedelta(days=retention_days)
        stmt = delete(SecurityReportModel).where(
            SecurityReportModel.user_id == self.user_id,
            SecurityReportModel.created_at < cutoff,
        )
        result = await self.session.execute(stmt)
        return int(result.rowcount or 0)

    async def bulk_delete(self, report_ids: list[uuid.UUID]) -> int:
        if not report_ids:
            return 0
        stmt = delete(SecurityReportModel).where(
            SecurityReportModel.user_id == self.user_id,
            SecurityReportModel.id.in_(report_ids),
        )
        result = await self.session.execute(stmt)
        return int(result.rowcount or 0)
