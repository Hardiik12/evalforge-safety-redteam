"""Repository for frozen safety suite snapshots."""

from collections.abc import Sequence

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.safety import SafetySuiteSnapshotModel


class SnapshotRepository:
    """Async database operations for SafetySuiteSnapshotModel."""

    @staticmethod
    async def get_by_id(session: AsyncSession, snapshot_id: str) -> SafetySuiteSnapshotModel | None:
        stmt = select(SafetySuiteSnapshotModel).where(SafetySuiteSnapshotModel.id == snapshot_id)
        result = await session.execute(stmt)
        return result.scalar_one_or_none()

    @staticmethod
    async def get_by_fingerprint(session: AsyncSession, fingerprint: str) -> SafetySuiteSnapshotModel | None:
        stmt = select(SafetySuiteSnapshotModel).where(SafetySuiteSnapshotModel.snapshot_fingerprint == fingerprint)
        result = await session.execute(stmt)
        return result.scalar_one_or_none()

    @staticmethod
    async def list_by_suite(session: AsyncSession, suite_id: str) -> Sequence[SafetySuiteSnapshotModel]:
        stmt = (
            select(SafetySuiteSnapshotModel)
            .where(SafetySuiteSnapshotModel.suite_id == suite_id)
            .order_by(SafetySuiteSnapshotModel.version.desc())
        )
        result = await session.execute(stmt)
        return result.scalars().all()

    @staticmethod
    async def create(session: AsyncSession, model: SafetySuiteSnapshotModel) -> SafetySuiteSnapshotModel:
        session.add(model)
        await session.flush()
        return model

