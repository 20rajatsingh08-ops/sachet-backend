"""User-scoped scan repository."""

from __future__ import annotations

import uuid

from sqlalchemy import delete

from app.database.models import ScanModel
from app.repositories.base import UserScopedRepository


class ScanRepository(UserScopedRepository[ScanModel]):
    model = ScanModel

    async def get_by_task_id(self, task_id: str) -> ScanModel | None:
        stmt = self.scoped_select().where(ScanModel.task_id == task_id)
        result = await self.session.execute(stmt)
        return result.scalar_one_or_none()

    async def create_scan(
        self,
        *,
        task_id: str,
        modality: str,
        transport: str,
        target_preview: str,
        masked_token_count: int = 0,
    ) -> ScanModel:
        record = ScanModel(
            user_id=self.user_id,
            task_id=task_id,
            modality=modality,
            transport=transport,
            status="queued",
            target_preview=target_preview[:512],
            masked_token_count=masked_token_count,
        )
        self.session.add(record)
        await self.session.flush()
        return record

    async def bulk_delete(self, scan_ids: list[uuid.UUID]) -> int:
        if not scan_ids:
            return 0
        stmt = delete(ScanModel).where(
            ScanModel.user_id == self.user_id,
            ScanModel.id.in_(scan_ids),
        )
        result = await self.session.execute(stmt)
        return int(result.rowcount or 0)
