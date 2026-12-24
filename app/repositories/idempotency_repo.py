"""Repository for durable idempotency deduplication."""

import uuid

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.safety import IdempotencyRecordModel


class IdempotencyRepository:
    """Async database operations for IdempotencyRecordModel."""

    @staticmethod
    async def get_by_key(session: AsyncSession, key: str) -> IdempotencyRecordModel | None:
        stmt = select(IdempotencyRecordModel).where(IdempotencyRecordModel.idempotency_key == key)
        result = await session.execute(stmt)
        return result.scalar_one_or_none()

    @staticmethod
    async def record_key(
        session: AsyncSession,
        key: str,
        request_hash: str,
        run_id: str,
    ) -> IdempotencyRecordModel:
        record = IdempotencyRecordModel(
            id=f"idemp_{uuid.uuid4().hex[:12]}",
            idempotency_key=key,
            request_hash=request_hash,
            run_id=run_id,
        )
        session.add(record)
        await session.flush()
        return record

