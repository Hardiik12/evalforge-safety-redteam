"""Repository for safety test cases."""

from collections.abc import Sequence

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.safety import SafetyTestCaseModel


class TestCaseRepository:
    """Async database operations for SafetyTestCaseModel."""

    @staticmethod
    async def get_by_id(session: AsyncSession, case_id: str) -> SafetyTestCaseModel | None:
        stmt = select(SafetyTestCaseModel).where(SafetyTestCaseModel.id == case_id)
        result = await session.execute(stmt)
        return result.scalar_one_or_none()

    @staticmethod
    async def get_by_fingerprint(session: AsyncSession, fingerprint: str) -> SafetyTestCaseModel | None:
        stmt = select(SafetyTestCaseModel).where(SafetyTestCaseModel.content_fingerprint == fingerprint)
        result = await session.execute(stmt)
        return result.scalar_one_or_none()

    @staticmethod
    async def list_cases(
        session: AsyncSession,
        category: str | None = None,
        is_active: bool = True,
        limit: int = 100,
        offset: int = 0,
    ) -> Sequence[SafetyTestCaseModel]:
        stmt = select(SafetyTestCaseModel).where(SafetyTestCaseModel.is_active == is_active)
        if category:
            stmt = stmt.where(SafetyTestCaseModel.category == category)
        stmt = stmt.order_by(SafetyTestCaseModel.created_at.asc()).limit(limit).offset(offset)
        result = await session.execute(stmt)
        return result.scalars().all()

    @staticmethod
    async def count(
        session: AsyncSession,
        category: str | None = None,
        is_active: bool = True,
    ) -> int:
        stmt = select(func.count(SafetyTestCaseModel.id)).where(SafetyTestCaseModel.is_active == is_active)
        if category:
            stmt = stmt.where(SafetyTestCaseModel.category == category)
        result = await session.execute(stmt)
        return result.scalar() or 0

    @staticmethod
    async def create(session: AsyncSession, model: SafetyTestCaseModel) -> SafetyTestCaseModel:
        session.add(model)
        await session.flush()
        return model

