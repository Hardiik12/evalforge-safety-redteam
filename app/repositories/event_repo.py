"""Repository for append-only audit lifecycle events."""

import uuid
from collections.abc import Sequence
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.safety import SafetyEventModel


class EventRepository:
    """Async database operations for SafetyEventModel."""

    @staticmethod
    async def record_event(
        session: AsyncSession,
        run_id: str,
        event_type: str,
        payload: dict[str, Any] | None = None,
    ) -> SafetyEventModel:
        event = SafetyEventModel(
            id=f"evt_{uuid.uuid4().hex[:12]}",
            run_id=run_id,
            event_type=event_type,
            payload=payload or {},
        )
        session.add(event)
        await session.flush()
        return event

    @staticmethod
    async def get_by_run_id(
        session: AsyncSession,
        run_id: str,
    ) -> Sequence[SafetyEventModel]:
        stmt = (
            select(SafetyEventModel)
            .where(SafetyEventModel.run_id == run_id)
            .order_by(SafetyEventModel.created_at.asc())
        )
        result = await session.execute(stmt)
        return result.scalars().all()

