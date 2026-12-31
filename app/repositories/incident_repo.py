"""User-scoped incident & playbook action repository."""

from __future__ import annotations

import uuid
from datetime import datetime, timezone

from sqlalchemy import select

from app.database.models import IncidentActionModel, IncidentModel
from app.repositories.base import UserScopedRepository


class IncidentRepository(UserScopedRepository[IncidentModel]):
    model = IncidentModel

    async def list_by_status(self, status: str) -> list[IncidentModel]:
        stmt = (
            self.scoped_select()
            .where(IncidentModel.status == status)
            .order_by(IncidentModel.created_at.desc())
        )
        result = await self.session.execute(stmt)
        return list(result.scalars().all())

    async def update_status(
        self, incident_id: uuid.UUID, new_status: str
    ) -> IncidentModel | None:
        record = await self.get_by_id(incident_id)
        if record is None:
            return None
        record.status = new_status
        await self.session.flush()
        return record

    async def toggle_action_status(
        self, incident_id: uuid.UUID, action_id: uuid.UUID, new_status: str
    ) -> IncidentActionModel | None:
        stmt = select(IncidentActionModel).where(
            IncidentActionModel.id == action_id,
            IncidentActionModel.incident_id == incident_id,
            IncidentActionModel.user_id == self.user_id,
        )
        result = await self.session.execute(stmt)
        action = result.scalar_one_or_none()
        if action is None:
            return None
        action.status = new_status
        action.completed_at = datetime.now(timezone.utc) if new_status == "done" else None
        await self.session.flush()
        return action
