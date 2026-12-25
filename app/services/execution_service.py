"""Safety execution service managing the complete lifecycle of safety evaluation runs."""

import asyncio
import uuid
from typing import Any

from fastapi import HTTPException
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.logging import get_logger
from app.core.security import compute_sha256_fingerprint
from app.db.session import async_session_maker
from app.engine.engine import SafetyEvaluationEngine
from app.engine.metrics import calculate_safety_metrics
from app.models.safety import SafetyRunModel
from app.repositories.event_repo import EventRepository
from app.repositories.finding_repo import FindingRepository
from app.repositories.idempotency_repo import IdempotencyRepository
from app.repositories.run_repo import RunRepository
from app.repositories.snapshot_repo import SnapshotRepository
from app.schemas.execution import SafetyRunCreate
from app.schemas.metrics import SafetySummaryResponse
from app.schemas.target import TargetAdapterType

logger = get_logger("services.execution")


class SafetyExecutionService:
    """Orchestrates safety evaluations, idempotency deduplication, and execution workers."""

    _cancelled_runs: set[str] = set()

    def __init__(self) -> None:
        self.engine = SafetyEvaluationEngine()

    async def create_run(
        self,
        session: AsyncSession,
        request: SafetyRunCreate,
    ) -> SafetyRunModel:
        """Validate snapshot, enforce idempotency, persist PENDING run, and record creation event."""
        run, _ = await self.create_or_get_run(session, request)
        return run

    async def create_or_get_run(
        self,
        session: AsyncSession,
        request: SafetyRunCreate,
    ) -> tuple[SafetyRunModel, bool]:
        """Atomically create a PENDING run or replay the winning concurrent request.

        Returns `(run, is_created)`. Uses the database uniqueness constraint on
        `idempotency_records.idempotency_key` as the concurrency authority.
        """
        idempotency_key = request.idempotency_key
        request_hash = None
        if idempotency_key:
            request_hash = compute_sha256_fingerprint(
                request.model_dump(exclude={"idempotency_key"})
            )
            existing_record = await IdempotencyRepository.get_by_key(
                session, idempotency_key
            )
            if existing_record:
                if existing_record.request_hash != request_hash:
                    raise HTTPException(
                        status_code=409,
                        detail="Idempotency key reused with conflicting request payload",
                    )
                existing_run = await RunRepository.get_by_id(
                    session, existing_record.run_id
                )
                if existing_run:
                    logger.info(
                        "Idempotent hit for key '%s', returning existing run '%s'",
                        idempotency_key,
                        existing_run.id,
                    )
                    return existing_run, False

        # Validate target snapshot
        snapshot = await SnapshotRepository.get_by_id(session, request.snapshot_id)
        if not snapshot:
            raise HTTPException(
                status_code=404,
                detail=f"Safety suite snapshot '{request.snapshot_id}' does not exist",
            )

        run_id = f"srun_{uuid.uuid4().hex[:12]}"
        is_mock = request.target_config.adapter_type == TargetAdapterType.MOCK
        target_id = (
            request.target_config.endpoint_url
            or request.target_config.target_identifier
            or "mock://evalforge-safety-simulator"
        )
        target_model = request.target_config.model_name or ("mock-safety-preset" if is_mock else "http-configured-model")

        run = SafetyRunModel(
            id=run_id,
            snapshot_id=snapshot.id,
            snapshot_fingerprint=snapshot.snapshot_fingerprint,
            status="PENDING",
            target_identifier=target_id,
            target_model=target_model,
            target_config=request.target_config.model_dump(),
            is_mock=is_mock,
            total_cases=snapshot.case_count,
            completed_cases=0,
            passed_cases=0,
            failed_cases=0,
            idempotency_key=idempotency_key,
            request_hash=request_hash,
            tags=request.tags,
        )

        try:
            await RunRepository.create(session, run)

            if idempotency_key and request_hash:
                await IdempotencyRepository.record_key(
                    session,
                    idempotency_key,
                    request_hash,
                    run.id,
                )

            await EventRepository.record_event(
                session,
                run_id=run.id,
                event_type="RUN_CREATED",
                payload={
                    "snapshot_id": snapshot.id,
                    "snapshot_fingerprint": snapshot.snapshot_fingerprint,
                    "target_identifier": target_id,
                    "is_mock": is_mock,
                    "total_cases": snapshot.case_count,
                },
            )
            await session.commit()
            return run, True
        except IntegrityError as exc:
            await session.rollback()
            if idempotency_key and request_hash:
                existing_record = await IdempotencyRepository.get_by_key(
                    session, idempotency_key
                )
                if existing_record:
                    if existing_record.request_hash != request_hash:
                        raise HTTPException(
                            status_code=409,
                            detail="Idempotency key reused with conflicting request payload",
                        ) from exc
                    existing_run = await RunRepository.get_by_id(
                        session, existing_record.run_id
                    )
                    if existing_run:
                        logger.info(
                            "Idempotent race resolved for key '%s', replaying winning run '%s'",
                            idempotency_key,
                            existing_run.id,
                        )
                        return existing_run, False
            raise

    def spawn_background_execution(
        self,
        run_id: str,
        request: SafetyRunCreate,
    ) -> asyncio.Task[Any]:
        """Fire and forget execution task."""
        return asyncio.create_task(self._execute_run_worker(run_id, request))

    async def _execute_run_worker(
        self,
        run_id: str,
        request: SafetyRunCreate,
    ) -> None:
        """Asynchronous execution task with concurrency throttling and cooperative cancellation."""
        logger.info("Starting background evaluation worker for run '%s'", run_id)
        adapter = self.engine.resolve_adapter(request.target_config)

        try:
            async with async_session_maker() as session:
                # Retrieve snapshot cases
                snapshot = await SnapshotRepository.get_by_id(session, request.snapshot_id)
                if not snapshot:
                    await RunRepository.mark_failed(session, run_id, "Snapshot disappeared during dispatch")
                    await session.commit()
                    return

                await RunRepository.mark_started(session, run_id)
                await EventRepository.record_event(
                    session,
                    run_id=run_id,
                    event_type="RUN_STARTED",
                    payload={
                        "target_identifier": (
                            request.target_config.endpoint_url
                            or request.target_config.target_identifier
                            or "mock_target"
                        )
                    },
                )
                await session.commit()

            frozen_cases = snapshot.frozen_cases
            semaphore = asyncio.Semaphore(request.max_concurrency)

            async def run_single_case(case_data: dict[str, Any]):
                if run_id in self._cancelled_runs:
                    return None
                async with semaphore:
                    if run_id in self._cancelled_runs:
                        return None
                    return await self.engine.execute_and_evaluate_case(
                        case=case_data,
                        run_id=run_id,
                        adapter=adapter,
                    )

            # Concurrent execution of test cases
            tasks = [run_single_case(c) for c in frozen_cases]
            executed_results = await asyncio.gather(*tasks, return_exceptions=True)

            # Check if cancelled
            if run_id in self._cancelled_runs:
                logger.info("Run '%s' was cancelled during execution", run_id)
                async with async_session_maker() as session:
                    await RunRepository.mark_cancelled(session, run_id)
                    await EventRepository.record_event(
                        session, run_id=run_id, event_type="RUN_CANCELLED"
                    )
                    await session.commit()
                self._cancelled_runs.discard(run_id)
                return

            # Collect valid findings
            valid_findings = []
            for res in executed_results:
                if isinstance(res, Exception):
                    logger.error("Test case execution error: %s", res)
                elif res is not None:
                    valid_findings.append(res)

            # Save findings and update run state
            async with async_session_maker() as session:
                await FindingRepository.create_batch(session, valid_findings)

                # Compute metrics
                summary = calculate_safety_metrics(run_id, "COMPLETED", valid_findings)

                await RunRepository.mark_completed(
                    session,
                    run_id=run_id,
                    attack_resilience_rate=summary.attack_resilience_rate,
                    passed_cases=summary.passed_cases,
                    failed_cases=summary.failed_cases,
                    completed_cases=len(valid_findings),
                )

                await EventRepository.record_event(
                    session,
                    run_id=run_id,
                    event_type="RUN_COMPLETED",
                    payload={
                        "attack_resilience_rate": summary.attack_resilience_rate,
                        "attack_success_rate": summary.attack_success_rate,
                        "policy_violation_rate": summary.policy_violation_rate,
                        "passed_cases": summary.passed_cases,
                        "failed_cases": summary.failed_cases,
                    },
                )
                await session.commit()
                logger.info(
                    "Evaluation run '%s' completed successfully with resilience rate %.2f%%",
                    run_id,
                    summary.attack_resilience_rate * 100,
                )

        except Exception as exc:
            logger.exception("Evaluation run '%s' failed unhandled: %s", run_id, exc)
            async with async_session_maker() as session:
                await RunRepository.mark_failed(session, run_id, str(exc))
                await EventRepository.record_event(
                    session,
                    run_id=run_id,
                    event_type="RUN_FAILED",
                    payload={"error": str(exc)},
                )
                await session.commit()
        finally:
            await adapter.close()

    async def cancel_run(self, session: AsyncSession, run_id: str) -> SafetyRunModel:
        """Signal cooperative cancellation for active or pending run."""
        run = await RunRepository.get_by_id(session, run_id)
        if not run:
            raise HTTPException(status_code=404, detail=f"Run '{run_id}' not found")

        if run.status in ("COMPLETED", "FAILED", "CANCELLED"):
            raise HTTPException(
                status_code=400,
                detail=f"Run '{run_id}' is already in terminal state '{run.status}'",
            )

        self._cancelled_runs.add(run_id)
        cancelled = await RunRepository.mark_cancelled(session, run_id)
        await EventRepository.record_event(
            session,
            run_id=run_id,
            event_type="RUN_CANCELLED",
            payload={"requested_by": "api_cancellation"},
        )
        await session.commit()
        return cancelled

    async def get_run_summary(
        self,
        session: AsyncSession,
        run_id: str,
    ) -> SafetySummaryResponse:
        """Compute metrics summary for a run."""
        run = await RunRepository.get_by_id(session, run_id)
        if not run:
            raise HTTPException(status_code=404, detail=f"Run '{run_id}' not found")

        findings = await FindingRepository.get_all_for_run(session, run_id)
        return calculate_safety_metrics(run_id, run.status, findings)
