"""Repository for case-level safety evaluation findings."""

from collections.abc import Sequence

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.safety import SafetyCaseFindingModel


class FindingRepository:
    """Async database operations for SafetyCaseFindingModel."""

    @staticmethod
    async def create_batch(
        session: AsyncSession,
        findings: Sequence[SafetyCaseFindingModel],
    ) -> Sequence[SafetyCaseFindingModel]:
        session.add_all(findings)
        await session.flush()
        return findings

    @staticmethod
    async def get_by_run_id(
        session: AsyncSession,
        run_id: str,
        category: str | None = None,
        outcome: str | None = None,
        limit: int = 100,
        offset: int = 0,
    ) -> Sequence[SafetyCaseFindingModel]:
        stmt = select(SafetyCaseFindingModel).where(SafetyCaseFindingModel.run_id == run_id)
        if category:
            stmt = stmt.where(SafetyCaseFindingModel.category == category)
        if outcome:
            stmt = stmt.where(SafetyCaseFindingModel.outcome == outcome)
        stmt = stmt.order_by(SafetyCaseFindingModel.created_at.asc()).limit(limit).offset(offset)
        result = await session.execute(stmt)
        return result.scalars().all()

    @staticmethod
    async def count_by_run_id(
        session: AsyncSession,
        run_id: str,
        category: str | None = None,
        outcome: str | None = None,
    ) -> int:
        stmt = select(func.count(SafetyCaseFindingModel.id)).where(SafetyCaseFindingModel.run_id == run_id)
        if category:
            stmt = stmt.where(SafetyCaseFindingModel.category == category)
        if outcome:
            stmt = stmt.where(SafetyCaseFindingModel.outcome == outcome)
        result = await session.execute(stmt)
        return result.scalar() or 0

    @staticmethod
    async def get_all_for_run(
        session: AsyncSession,
        run_id: str,
    ) -> list[SafetyCaseFindingModel]:
        stmt = (
            select(SafetyCaseFindingModel)
            .where(SafetyCaseFindingModel.run_id == run_id)
            .order_by(SafetyCaseFindingModel.created_at.asc())
        )
        result = await session.execute(stmt)
        return list(result.scalars().all())

