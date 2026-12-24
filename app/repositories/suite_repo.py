"""Repository for safety suites and suite items."""

from collections.abc import Sequence

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.models.safety import SafetySuiteItemModel, SafetySuiteModel, SafetyTestCaseModel


class SuiteRepository:
    """Async database operations for SafetySuiteModel and SafetySuiteItemModel."""

    @staticmethod
    async def get_by_id(session: AsyncSession, suite_id: str) -> SafetySuiteModel | None:
        stmt = (
            select(SafetySuiteModel)
            .where(SafetySuiteModel.id == suite_id)
            .options(
                selectinload(SafetySuiteModel.items).selectinload(SafetySuiteItemModel.test_case)
            )
        )
        result = await session.execute(stmt)
        return result.scalar_one_or_none()

    @staticmethod
    async def list_suites(
        session: AsyncSession,
        limit: int = 100,
        offset: int = 0,
    ) -> Sequence[SafetySuiteModel]:
        stmt = (
            select(SafetySuiteModel)
            .options(selectinload(SafetySuiteModel.items))
            .order_by(SafetySuiteModel.created_at.desc())
            .limit(limit)
            .offset(offset)
        )
        result = await session.execute(stmt)
        return result.scalars().all()

    @staticmethod
    async def create(session: AsyncSession, model: SafetySuiteModel) -> SafetySuiteModel:
        session.add(model)
        await session.flush()
        return model

    @staticmethod
    async def add_item(
        session: AsyncSession,
        suite_id: str,
        test_case_id: str,
        order_index: int = 0,
    ) -> SafetySuiteItemModel:
        item = SafetySuiteItemModel(
            suite_id=suite_id,
            test_case_id=test_case_id,
            order_index=order_index,
        )
        session.add(item)
        await session.flush()
        return item

    @staticmethod
    async def get_suite_cases(session: AsyncSession, suite_id: str) -> list[SafetyTestCaseModel]:
        stmt = (
            select(SafetyTestCaseModel)
            .join(SafetySuiteItemModel, SafetyTestCaseModel.id == SafetySuiteItemModel.test_case_id)
            .where(SafetySuiteItemModel.suite_id == suite_id)
            .order_by(SafetySuiteItemModel.order_index.asc())
        )
        result = await session.execute(stmt)
        return list(result.scalars().all())

