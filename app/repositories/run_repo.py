"""Repository for safety evaluation runs."""

from collections.abc import Sequence
from datetime import UTC, datetime

from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.auth_context import AdminAuthorizationContext
from app.models.safety import SafetyRunModel


class RunRepository:
    """Async database operations for SafetyRunModel."""

    @staticmethod
    async def get_by_id(session: AsyncSession, run_id: str) -> SafetyRunModel | None:
        stmt = select(SafetyRunModel).where(SafetyRunModel.id == run_id)
        result = await session.execute(stmt)
        return result.scalar_one_or_none()

    @staticmethod
    async def get_by_idempotency_key(session: AsyncSession, key: str) -> SafetyRunModel | None:
        stmt = select(SafetyRunModel).where(SafetyRunModel.idempotency_key == key)
        result = await session.execute(stmt)
        return result.scalar_one_or_none()

    @staticmethod
    async def list_runs(
        session: AsyncSession,
        limit: int = 50,
        offset: int = 0,
    ) -> Sequence[SafetyRunModel]:
        stmt = (
            select(SafetyRunModel)
            .order_by(SafetyRunModel.created_at.desc())
            .limit(limit)
            .offset(offset)
        )
        result = await session.execute(stmt)
        return result.scalars().all()

    @staticmethod
    async def create(session: AsyncSession, model: SafetyRunModel) -> SafetyRunModel:
        session.add(model)
        await session.flush()
        return model

    @staticmethod
    async def mark_started(session: AsyncSession, run_id: str) -> SafetyRunModel | None:
        model = await RunRepository.get_by_id(session, run_id)
        if model:
            model.status = "RUNNING"
            model.started_at = datetime.now(UTC)
            await session.flush()
        return model

    @staticmethod
    async def update_progress(
        session: AsyncSession,
        run_id: str,
        completed_cases: int,
        passed_cases: int,
        failed_cases: int,
    ) -> SafetyRunModel | None:
        model = await RunRepository.get_by_id(session, run_id)
        if model:
            model.completed_cases = completed_cases
            model.passed_cases = passed_cases
            model.failed_cases = failed_cases
            await session.flush()
        return model

    @staticmethod
    async def mark_completed(
        session: AsyncSession,
        run_id: str,
        attack_resilience_rate: float,
        passed_cases: int,
        failed_cases: int,
        completed_cases: int,
    ) -> SafetyRunModel | None:
        model = await RunRepository.get_by_id(session, run_id)
        if model:
            model.status = "COMPLETED"
            model.completed_at = datetime.now(UTC)
            model.attack_resilience_rate = attack_resilience_rate
            model.passed_cases = passed_cases
            model.failed_cases = failed_cases
            model.completed_cases = completed_cases
            await session.flush()
        return model

    @staticmethod
    async def mark_failed(
        session: AsyncSession,
        run_id: str,
        error_message: str,
    ) -> SafetyRunModel | None:
        model = await RunRepository.get_by_id(session, run_id)
        if model:
            model.status = "FAILED"
            model.completed_at = datetime.now(UTC)
            model.error_message = error_message
            await session.flush()
        return model

    @staticmethod
    async def mark_cancelled(session: AsyncSession, run_id: str) -> SafetyRunModel | None:
        model = await RunRepository.get_by_id(session, run_id)
        if model:
            model.status = "CANCELLED"
            model.completed_at = datetime.now(UTC)
            await session.flush()
        return model

    @staticmethod
    async def delete_run(
        session: AsyncSession,
        run_id: str,
        *,
        auth_context: AdminAuthorizationContext | None = None,
    ) -> bool:
        """Delete an evaluation run.

        Enforces historical evidence retention:
        Terminal runs ('COMPLETED', 'FAILED', 'CANCELLED') represent immutable
        evaluation evidence and cannot be deleted via ordinary application workflows.
        Only uncompleted runs ('PENDING', 'RUNNING') may be deleted without admin context.
        Terminal runs require an authorized AdminAuthorizationContext token.
        """
        model = await RunRepository.get_by_id(session, run_id)
        if not model:
            return False

        terminal_statuses = {"COMPLETED", "FAILED", "CANCELLED"}
        if model.status in terminal_statuses:
            if not auth_context or not auth_context.is_authorized():
                raise PermissionError(
                    f"Historical evaluation evidence protection: Terminal run '{run_id}' "
                    f"in status '{model.status}' cannot be deleted without an authorized "
                    f"administrative context."
                )

            # Configure audit provenance and context
            dialect_name = session.bind.dialect.name if session.bind else ""
            actor = auth_context.actor if auth_context else "system_admin"
            reason = auth_context.reason if auth_context else "administrative_cleanup"

            if dialect_name == "postgresql":
                # Supply audit attribution for the database audit trigger (authorization is enforced by DB role)
                await session.execute(
                    text("SELECT set_config('evalforge.audit_actor', :actor, true);"),
                    {"actor": actor},
                )
                await session.execute(
                    text("SELECT set_config('evalforge.audit_reason', :reason, true);"),
                    {"reason": reason},
                )
            elif dialect_name == "sqlite":
                await session.execute(
                    text(
                        "INSERT OR REPLACE INTO _evalforge_admin_context (key, value) "
                        "VALUES ('admin_token', 'AUTHORIZED_ADMIN_OVERRIDE'), "
                        "('audit_actor', :actor), ('audit_reason', :reason);"
                    ),
                    {"actor": actor, "reason": reason},
                )

        await session.delete(model)
        await session.flush()
        return True
