"""Base user-scoped repository enforcing tenant filtering on every query."""

from __future__ import annotations

import uuid
from typing import Generic, TypeVar

from sqlalchemy import Select, delete, select
from sqlalchemy.ext.asyncio import AsyncSession

ModelT = TypeVar("ModelT")


class UserScopedRepository(Generic[ModelT]):
    """Enforces user_id ownership predicate on all CRUD operations."""

    model: type[ModelT]

    def __init__(self, session: AsyncSession, user_id: uuid.UUID) -> None:
        if user_id is None:
            raise ValueError("UserScopedRepository requires a non-null user_id.")
        self.session = session
        self.user_id = user_id

    def scoped_select(self) -> Select[tuple[ModelT]]:
        return select(self.model).where(self.model.user_id == self.user_id)  # type: ignore[attr-defined]

    async def get_by_id(self, record_id: uuid.UUID) -> ModelT | None:
        stmt = self.scoped_select().where(self.model.id == record_id)  # type: ignore[attr-defined]
        result = await self.session.execute(stmt)
        return result.scalar_one_or_none()

    async def list_recent(self, *, limit: int = 50, offset: int = 0) -> list[ModelT]:
        stmt = (
            self.scoped_select()
            .order_by(self.model.created_at.desc())  # type: ignore[attr-defined]
            .limit(max(1, min(limit, 200)))
            .offset(max(0, offset))
        )
        result = await self.session.execute(stmt)
        return list(result.scalars().all())

    async def delete_by_id(self, record_id: uuid.UUID) -> bool:
        stmt = delete(self.model).where(
            self.model.id == record_id,  # type: ignore[attr-defined]
            self.model.user_id == self.user_id,  # type: ignore[attr-defined]
        )
        result = await self.session.execute(stmt)
        return bool(result.rowcount and result.rowcount > 0)

    async def delete_all_for_user(self) -> int:
        stmt = delete(self.model).where(self.model.user_id == self.user_id)  # type: ignore[attr-defined]
        result = await self.session.execute(stmt)
        return int(result.rowcount or 0)
