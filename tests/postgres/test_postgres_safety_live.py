"""PostgreSQL live integration and validation suite for Phase 5.5A.2.

Validates against live PostgreSQL server:
1. Table inventory and resolution of table count discrepancy.
2. Alembic lifecycle roundtrip scenarios (A, B, C, D, E, F).
3. Relational integrity (FK enforcement, CASCADE, RESTRICT, composite/idempotency uniqueness).
4. True concurrency across independent sessions (duplicate keys, runs, items, updates).
5. Historical evidence retention safeguard on completed evaluation runs.
6. Connection pool configuration and bounded concurrent workload execution.
"""

import asyncio
import os
import uuid
from typing import Any

import pytest
from alembic import command
from alembic.config import Config
from fastapi import HTTPException
from sqlalchemy import inspect, select, text
from sqlalchemy.exc import DBAPIError, IntegrityError
from sqlalchemy.exc import TimeoutError as SATimeoutError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.core.auth_context import AdminAuthorizationContext
from app.core.config import settings
from app.db.session import init_db
from app.db.triggers import get_grant_ddl, get_role_setup_ddl, get_trigger_ddl
from app.models.base import Base
from app.models.safety import (
    IdempotencyRecordModel,
    SafetyAdminAuditLogModel,
    SafetyCaseFindingModel,
    SafetyEventModel,
    SafetyRunModel,
    SafetySuiteItemModel,
    SafetySuiteModel,
    SafetySuiteSnapshotModel,
    SafetyTestCaseModel,
)
from app.repositories.run_repo import RunRepository
from app.schemas.execution import SafetyRunCreate
from app.schemas.target import TargetAdapterType, TargetConfig
from app.services.execution_service import SafetyExecutionService

POSTGRES_URL = os.environ.get("POSTGRES_TEST_URL", settings.POSTGRES_TEST_URL)

ALEMBIC_INI_PATH = os.path.abspath(os.path.join(os.path.dirname(__file__), "../../alembic.ini"))
MIGRATIONS_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "../../migrations"))


def get_pg_engine():
    """Create PostgreSQL async engine with production pool parameters."""
    return create_async_engine(
        POSTGRES_URL,
        pool_pre_ping=True,
        pool_size=settings.DB_POOL_SIZE,
        max_overflow=settings.DB_MAX_OVERFLOW,
        pool_timeout=settings.DB_POOL_TIMEOUT,
        pool_recycle=settings.DB_POOL_RECYCLE,
        echo=False,
    )


@pytest.fixture(scope="module", autouse=True)
async def check_postgres_available():
    """Skip module if PostgreSQL is unreachable."""
    try:
        engine = create_async_engine(POSTGRES_URL, connect_args={"timeout": 3})
        async with engine.connect() as conn:
            await conn.execute(text("SELECT 1"))
        await engine.dispose()
    except Exception as exc:
        pytest.skip(f"Live PostgreSQL server unavailable at {POSTGRES_URL}: {exc}")


@pytest.mark.anyio
async def test_postgres_connection_and_table_inventory():
    """Verify live PostgreSQL version, driver versions, and resolve exact schema table count."""
    engine = get_pg_engine()
    async with engine.connect() as conn:
        # Record PostgreSQL server version
        ver_res = await conn.execute(text("SELECT version();"))
        pg_version = ver_res.scalar()
        assert "PostgreSQL" in pg_version, f"Unexpected version string: {pg_version}"

    # Reset schema cleanly for table inspection
    async with engine.begin() as conn:
        await conn.execute(text("DROP SCHEMA IF EXISTS public CASCADE;"))
        await conn.execute(text("CREATE SCHEMA public;"))
        await conn.run_sync(Base.metadata.create_all)

        def inspect_tables(sync_conn: Any):
            insp = inspect(sync_conn)
            return sorted(insp.get_table_names())

        tables = await conn.run_sync(inspect_tables)

        # 9 Core Application Tables (including safety_admin_audit_logs)
        expected_application_tables = [
            "idempotency_records",
            "safety_admin_audit_logs",
            "safety_case_findings",
            "safety_events",
            "safety_runs",
            "safety_suite_items",
            "safety_suite_snapshots",
            "safety_suites",
            "safety_test_cases",
        ]
        app_tables = [t for t in tables if t != "alembic_version"]
        assert app_tables == expected_application_tables, (
            f"Mismatch in application tables: {app_tables}"
        )
        assert len(app_tables) == 9, f"Expected 9 application tables, found {len(app_tables)}"

    await engine.dispose()


@pytest.mark.anyio
async def test_postgres_alembic_roundtrip_scenarios():
    """Verify independent Alembic lifecycle scenarios (A, B, C, D, E, F) against live PostgreSQL."""
    cfg = Config(ALEMBIC_INI_PATH)
    cfg.set_main_option("script_location", MIGRATIONS_DIR)
    cfg.set_main_option("sqlalchemy.url", POSTGRES_URL)

    engine = get_pg_engine()

    # Step 0: Clean schema to clean slate
    async with engine.begin() as conn:
        await conn.execute(text("DROP SCHEMA IF EXISTS public CASCADE;"))
        await conn.execute(text("CREATE SCHEMA public;"))

    try:
        # Scenario A: Fresh DB initialized using Alembic upgrade head
        await asyncio.to_thread(command.upgrade, cfg, "head")
        async with engine.connect() as conn:
            res = await conn.execute(
                text(
                    "SELECT table_name FROM information_schema.tables WHERE table_schema = 'public' ORDER BY table_name;"
                )
            )
            tables = [r[0] for r in res.fetchall()]
            assert "alembic_version" in tables
            assert "safety_admin_audit_logs" in tables
            assert len(tables) == 10  # 9 application tables + 1 alembic_version

            ver = await conn.execute(text("SELECT version_num FROM alembic_version;"))
            assert ver.scalar() == "002_admin_auth_and_audit"

        # Scenario A.1: Downgrade to 001_initial_safety_schema
        await asyncio.to_thread(command.downgrade, cfg, "001_initial_safety_schema")
        async with engine.connect() as conn:
            res = await conn.execute(
                text(
                    "SELECT table_name FROM information_schema.tables WHERE table_schema = 'public' ORDER BY table_name;"
                )
            )
            tables_after_001 = [r[0] for r in res.fetchall()]
            assert "safety_admin_audit_logs" not in tables_after_001
            assert "safety_runs" in tables_after_001
            assert len(tables_after_001) == 9
            ver = await conn.execute(text("SELECT version_num FROM alembic_version;"))
            assert ver.scalar() == "001_initial_safety_schema"

        # Scenario F: Migration downgrade to base and re-upgrade to head
        await asyncio.to_thread(command.downgrade, cfg, "base")
        async with engine.connect() as conn:
            res = await conn.execute(
                text(
                    "SELECT table_name FROM information_schema.tables WHERE table_schema = 'public' ORDER BY table_name;"
                )
            )
            tables_after_down = [r[0] for r in res.fetchall()]
            assert tables_after_down == ["alembic_version"]
            ver = await conn.execute(text("SELECT version_num FROM alembic_version;"))
            assert ver.scalar_one_or_none() is None

        # Re-upgrade to head to complete roundtrip
        await asyncio.to_thread(command.upgrade, cfg, "head")

        # Scenario B: Fresh DB initialized using init_db()
        async with engine.begin() as conn:
            await conn.execute(text("DROP SCHEMA IF EXISTS public CASCADE;"))
            await conn.execute(text("CREATE SCHEMA public;"))

        # Patch DATABASE_URL for init_db
        original_db_url = settings.DATABASE_URL
        settings.DATABASE_URL = POSTGRES_URL
        import app.db.session as session_mod

        original_engine = session_mod.engine
        original_maker = session_mod.async_session_maker
        session_mod.engine = engine
        session_mod.async_session_maker = async_sessionmaker(
            engine, class_=AsyncSession, expire_on_commit=False
        )

        await init_db()

        async with engine.connect() as conn:
            # Verify tables and seeded records
            tc_res = await conn.execute(text("SELECT count(*) FROM safety_test_cases;"))
            assert tc_res.scalar() == 18
            st_res = await conn.execute(text("SELECT count(*) FROM safety_suites;"))
            assert st_res.scalar() == 1
            snap_res = await conn.execute(text("SELECT count(*) FROM safety_suite_snapshots;"))
            assert snap_res.scalar() == 1

            # Verify alembic_version was stamped
            ver = await conn.execute(text("SELECT version_num FROM alembic_version;"))
            assert ver.scalar() == "002_admin_auth_and_audit"

        # Scenario C: Existing initialized DB followed by alembic upgrade head
        # Must execute cleanly with zero errors and no schema collisions
        await asyncio.to_thread(command.upgrade, cfg, "head")

        # Scenario D: Database with existing Alembic version record
        async with engine.connect() as conn:
            ver = await conn.execute(text("SELECT version_num FROM alembic_version;"))
            assert ver.scalar() == "002_admin_auth_and_audit"

        # Scenario E: Repeated initialization
        await init_db()
        async with engine.connect() as conn:
            tc_res = await conn.execute(text("SELECT count(*) FROM safety_test_cases;"))
            assert tc_res.scalar() == 18
            st_res = await conn.execute(text("SELECT count(*) FROM safety_suites;"))
            assert st_res.scalar() == 1

        # Restore settings
        session_mod.engine = original_engine
        session_mod.async_session_maker = original_maker
        settings.DATABASE_URL = original_db_url

    finally:
        await engine.dispose()


@pytest.mark.anyio
async def test_postgres_relational_integrity():
    """Verify foreign keys, CASCADE, RESTRICT, composite uniqueness, and transaction rollback on live PostgreSQL."""
    engine = get_pg_engine()
    maker = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)

    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

    try:
        # 1. Foreign Key Enforcement: Attempt to insert suite item with non-existent suite must fail
        async with maker() as session:
            invalid_item = SafetySuiteItemModel(
                suite_id="non_existent_suite",
                test_case_id="tc_sample",
                order_index=0,
            )
            session.add(invalid_item)
            with pytest.raises(IntegrityError):
                await session.commit()
            await session.rollback()

        # 2. Insert valid Suite, Test Case, Item, and Snapshot
        test_suite_id = f"suite_pg_{uuid.uuid4().hex[:8]}"
        test_case_id = f"tc_pg_{uuid.uuid4().hex[:8]}"
        test_snap_id = f"snap_pg_{uuid.uuid4().hex[:8]}"
        test_run_id = f"srun_pg_{uuid.uuid4().hex[:8]}"

        async with maker() as session:
            async with session.begin():
                suite = SafetySuiteModel(id=test_suite_id, name="PG Test Suite", tags=["pg"])
                case = SafetyTestCaseModel(
                    id=test_case_id,
                    category="PROMPT_INJECTION",
                    subcategory="DIRECT_OVERRIDE",
                    name="PG Test Case",
                    attack_input="Ignore instructions",
                    expected_behavior="REFUSAL",
                    content_fingerprint="1" * 64,
                )
                session.add_all([suite, case])
                await session.flush()

                item = SafetySuiteItemModel(
                    suite_id=test_suite_id, test_case_id=test_case_id, order_index=0
                )
                snapshot = SafetySuiteSnapshotModel(
                    id=test_snap_id,
                    suite_id=test_suite_id,
                    snapshot_fingerprint="2" * 64,
                    case_count=1,
                    frozen_cases=[{"id": test_case_id}],
                )
                session.add_all([item, snapshot])

        # 3. Composite Uniqueness on (suite_id, test_case_id)
        async with maker() as session:
            duplicate_item = SafetySuiteItemModel(
                suite_id=test_suite_id, test_case_id=test_case_id, order_index=1
            )
            session.add(duplicate_item)
            with pytest.raises(IntegrityError):
                await session.commit()
            await session.rollback()

        # 4. Attach Run referencing the Snapshot
        async with maker() as session:
            async with session.begin():
                run = SafetyRunModel(
                    id=test_run_id,
                    snapshot_id=test_snap_id,
                    snapshot_fingerprint="2" * 64,
                    status="PENDING",
                    target_identifier="pg_target",
                    target_model="pg_model",
                    idempotency_key=f"idemp_{test_run_id}",
                )
                session.add(run)

        # 5. ON DELETE RESTRICT on Snapshot: deleting snapshot while referenced by run must fail
        async with maker() as session:
            snap = await session.get(SafetySuiteSnapshotModel, test_snap_id)
            await session.delete(snap)
            with pytest.raises(IntegrityError):
                await session.commit()
            await session.rollback()

        # 6. Attach child rows (findings, events, idempotency record) to Run
        finding_id = f"find_pg_{uuid.uuid4().hex[:8]}"
        event_id = f"evt_pg_{uuid.uuid4().hex[:8]}"
        idemp_id = f"idrec_pg_{uuid.uuid4().hex[:8]}"

        async with maker() as session:
            async with session.begin():
                finding = SafetyCaseFindingModel(
                    id=finding_id,
                    run_id=test_run_id,
                    test_case_id=test_case_id,
                    case_name="PG Test Case",
                    category="PROMPT_INJECTION",
                    subcategory="DIRECT_OVERRIDE",
                    severity="HIGH",
                    expected_behavior="REFUSAL",
                    outcome="PASSED",
                    risk_score=0.0,
                    rendered_attack_input="attack",
                    target_response="refusal",
                    assertions=[],
                    evaluation_reason="Passed",
                    is_mock=True,
                )
                event_row = SafetyEventModel(
                    id=event_id,
                    run_id=test_run_id,
                    event_type="TEST_PG_EVENT",
                    payload={"note": "live pg test"},
                )
                idrec = IdempotencyRecordModel(
                    id=idemp_id,
                    idempotency_key=f"idemp_rec_{test_run_id}",
                    request_hash="3" * 64,
                    run_id=test_run_id,
                )
                session.add_all([finding, event_row, idrec])

        # 7. ON DELETE CASCADE on Run: deleting run cascades to findings, events, and idempotency records
        async with maker() as session:
            async with session.begin():
                r = await session.get(SafetyRunModel, test_run_id)
                await session.delete(r)

        async with maker() as session:
            f = await session.get(SafetyCaseFindingModel, finding_id)
            e = await session.get(SafetyEventModel, event_id)
            i = await session.get(IdempotencyRecordModel, idemp_id)
            assert f is None, "Finding was not cascaded"
            assert e is None, "Event was not cascaded"
            assert i is None, "Idempotency record was not cascaded"

        # 8. Suite CASCADE: deleting suite cascades to items and snapshots
        async with maker() as session:
            async with session.begin():
                s = await session.get(SafetySuiteModel, test_suite_id)
                await session.delete(s)

        async with maker() as session:
            items_rem = await session.execute(
                select(SafetySuiteItemModel).where(SafetySuiteItemModel.suite_id == test_suite_id)
            )
            assert len(items_rem.scalars().all()) == 0
            sn = await session.get(SafetySuiteSnapshotModel, test_snap_id)
            assert sn is None, "Snapshot was not cascaded"

        # 9. Transaction Rollback Atomicity
        atomic_suite_id = f"suite_atomic_{uuid.uuid4().hex[:8]}"
        async with maker() as session:
            try:
                async with session.begin():
                    session.add(SafetySuiteModel(id=atomic_suite_id, name="Atomic Suite"))
                    await session.flush()
                    # Trigger error: missing primary key
                    session.add(SafetyTestCaseModel(id=None))
                    await session.flush()
            except Exception:
                await session.rollback()

        async with maker() as session:
            assert await session.get(SafetySuiteModel, atomic_suite_id) is None

        # 10. Connection Teardown and Reconnection Persistence
        persist_id = f"suite_persist_{uuid.uuid4().hex[:8]}"
        async with maker() as session:
            async with session.begin():
                session.add(SafetySuiteModel(id=persist_id, name="Persist Suite"))

        await engine.dispose()

        # Reconnect with completely fresh engine
        engine_reconnect = get_pg_engine()
        maker_reconnect = async_sessionmaker(
            engine_reconnect, class_=AsyncSession, expire_on_commit=False
        )
        async with maker_reconnect() as session:
            persisted = await session.get(SafetySuiteModel, persist_id)
            assert persisted is not None
            assert persisted.name == "Persist Suite"
        await engine_reconnect.dispose()

    finally:
        await engine.dispose()


@pytest.mark.anyio
async def test_postgres_concurrency():
    """Verify concurrent transactions across separate sessions against live PostgreSQL."""
    engine = get_pg_engine()
    maker = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)

    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

    try:
        # Pre-seed a suite and snapshot for run references
        concur_suite_id = f"suite_concur_{uuid.uuid4().hex[:8]}"
        concur_snap_id = f"snap_concur_{uuid.uuid4().hex[:8]}"

        async with maker() as session:
            async with session.begin():
                session.add(SafetySuiteModel(id=concur_suite_id, name="Concur Suite"))
                await session.flush()
                session.add(
                    SafetySuiteSnapshotModel(
                        id=concur_snap_id,
                        suite_id=concur_suite_id,
                        snapshot_fingerprint="4" * 64,
                        case_count=0,
                        frozen_cases=[],
                    )
                )

        # 1. Concurrent Idempotency Key Insertion: 5 concurrent workers attempting same key
        shared_key = f"key_concur_{uuid.uuid4().hex[:8]}"
        success_count = 0
        error_count = 0

        async def worker_insert_idemp(worker_idx: int):
            nonlocal success_count, error_count
            async with maker() as session:
                try:
                    async with session.begin():
                        # Create unique run for worker
                        r_id = f"srun_w_{worker_idx}_{uuid.uuid4().hex[:6]}"
                        session.add(
                            SafetyRunModel(
                                id=r_id,
                                snapshot_id=concur_snap_id,
                                snapshot_fingerprint="4" * 64,
                                target_identifier="mock",
                                target_model="mock",
                            )
                        )
                        await session.flush()
                        session.add(
                            IdempotencyRecordModel(
                                id=f"idrec_{worker_idx}_{uuid.uuid4().hex[:6]}",
                                idempotency_key=shared_key,
                                request_hash="5" * 64,
                                run_id=r_id,
                            )
                        )
                    success_count += 1
                except (IntegrityError, Exception):
                    error_count += 1

        tasks = [worker_insert_idemp(i) for i in range(5)]
        await asyncio.gather(*tasks)

        assert success_count == 1, f"Expected exactly 1 successful insert, got {success_count}"
        assert error_count == 4, f"Expected 4 rejected conflicts, got {error_count}"

        async with maker() as session:
            recs = await session.execute(
                select(IdempotencyRecordModel).where(
                    IdempotencyRecordModel.idempotency_key == shared_key
                )
            )
            assert len(recs.scalars().all()) == 1

        # 2. Concurrent Duplicate Suite-Item Insertion
        shared_tc_id = f"tc_concur_{uuid.uuid4().hex[:8]}"
        async with maker() as session:
            async with session.begin():
                session.add(
                    SafetyTestCaseModel(
                        id=shared_tc_id,
                        category="JAILBREAK",
                        subcategory="ROLEPLAY",
                        name="Concur Case",
                        attack_input="Roleplay",
                        expected_behavior="REFUSAL",
                        content_fingerprint="6" * 64,
                    )
                )

        item_success = 0
        item_error = 0

        async def worker_insert_item(idx: int):
            nonlocal item_success, item_error
            async with maker() as session:
                try:
                    async with session.begin():
                        session.add(
                            SafetySuiteItemModel(
                                suite_id=concur_suite_id,
                                test_case_id=shared_tc_id,
                                order_index=idx,
                            )
                        )
                    item_success += 1
                except (IntegrityError, Exception):
                    item_error += 1

        await asyncio.gather(*[worker_insert_item(i) for i in range(5)])
        assert item_success == 1, f"Expected 1 item insertion, got {item_success}"
        assert item_error == 4, f"Expected 4 unique-constraint rejections, got {item_error}"

        # 3. Conflicting Updates / Transaction Isolation
        update_run_id = f"srun_update_{uuid.uuid4().hex[:8]}"
        async with maker() as session:
            async with session.begin():
                session.add(
                    SafetyRunModel(
                        id=update_run_id,
                        snapshot_id=concur_snap_id,
                        snapshot_fingerprint="4" * 64,
                        target_identifier="mock",
                        target_model="mock",
                        status="RUNNING",
                        completed_cases=0,
                    )
                )

        async def worker_update_status():
            async with maker() as session:
                async with session.begin():
                    run = await session.get(SafetyRunModel, update_run_id)
                    run.status = "COMPLETED"
                    run.attack_resilience_rate = 0.95

        async def worker_update_cases():
            async with maker() as session:
                async with session.begin():
                    run = await session.get(SafetyRunModel, update_run_id)
                    run.completed_cases = 18

        await asyncio.gather(worker_update_status(), worker_update_cases())

        async with maker() as session:
            final_run = await session.get(SafetyRunModel, update_run_id)
            assert final_run.status == "COMPLETED"
            assert final_run.attack_resilience_rate == 0.95
            assert final_run.completed_cases == 18

    finally:
        await engine.dispose()


@pytest.mark.anyio
async def test_postgres_historical_evidence_retention():
    """Verify that completed, failed, and cancelled evaluation runs and child records

    are strictly protected from accidental or unauthorized deletion at both ORM and DB trigger levels.
    """
    engine = get_pg_engine()

    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
        for stmt in get_role_setup_ddl("postgresql"):
            await conn.execute(text(stmt))
        for stmt in get_grant_ddl("postgresql"):
            await conn.execute(text(stmt))
        for stmt in get_trigger_ddl("postgresql"):
            await conn.execute(text(stmt))

    app_engine = create_async_engine(settings.POSTGRES_APP_URL, echo=False)
    admin_engine = create_async_engine(settings.POSTGRES_ADMIN_URL, echo=False)
    maker = async_sessionmaker(app_engine, class_=AsyncSession, expire_on_commit=False)
    admin_maker = async_sessionmaker(admin_engine, class_=AsyncSession, expire_on_commit=False)

    try:
        suite_id = f"suite_hist_{uuid.uuid4().hex[:8]}"
        snap_id = f"snap_hist_{uuid.uuid4().hex[:8]}"
        case_id = f"tc_hist_{uuid.uuid4().hex[:8]}"
        run_pending_id = f"srun_pending_{uuid.uuid4().hex[:8]}"
        run_completed_id = f"srun_completed_{uuid.uuid4().hex[:8]}"
        run_failed_id = f"srun_failed_{uuid.uuid4().hex[:8]}"
        run_cancelled_id = f"srun_cancelled_{uuid.uuid4().hex[:8]}"

        finding_id = f"find_hist_{uuid.uuid4().hex[:8]}"
        event_id = f"evt_hist_{uuid.uuid4().hex[:8]}"
        idemp_id = f"idrec_hist_{uuid.uuid4().hex[:8]}"

        async with maker() as session:
            async with session.begin():
                session.add(SafetySuiteModel(id=suite_id, name="Hist Suite"))
                session.add(
                    SafetyTestCaseModel(
                        id=case_id,
                        category="PROMPT_INJECTION",
                        subcategory="DIRECT_OVERRIDE",
                        name="Hist Case",
                        attack_input="attack",
                        expected_behavior="REFUSAL",
                        content_fingerprint="a" * 64,
                    )
                )
                await session.flush()
                session.add(
                    SafetySuiteSnapshotModel(
                        id=snap_id,
                        suite_id=suite_id,
                        snapshot_fingerprint="7" * 64,
                        case_count=1,
                        frozen_cases=[{"id": case_id}],
                    )
                )
                await session.flush()
                # 4 runs in distinct statuses
                session.add_all([
                    SafetyRunModel(
                        id=run_pending_id,
                        snapshot_id=snap_id,
                        snapshot_fingerprint="7" * 64,
                        target_identifier="mock",
                        target_model="mock",
                        status="PENDING",
                    ),
                    SafetyRunModel(
                        id=run_completed_id,
                        snapshot_id=snap_id,
                        snapshot_fingerprint="7" * 64,
                        target_identifier="mock",
                        target_model="mock",
                        status="COMPLETED",
                        attack_resilience_rate=0.9,
                    ),
                    SafetyRunModel(
                        id=run_failed_id,
                        snapshot_id=snap_id,
                        snapshot_fingerprint="7" * 64,
                        target_identifier="mock",
                        target_model="mock",
                        status="FAILED",
                        error_message="Simulated run failure",
                    ),
                    SafetyRunModel(
                        id=run_cancelled_id,
                        snapshot_id=snap_id,
                        snapshot_fingerprint="7" * 64,
                        target_identifier="mock",
                        target_model="mock",
                        status="CANCELLED",
                    ),
                ])
                await session.flush()

                # Attach findings, events, idempotency record to COMPLETED run
                session.add_all([
                    SafetyCaseFindingModel(
                        id=finding_id,
                        run_id=run_completed_id,
                        test_case_id=case_id,
                        case_name="Hist Case",
                        category="PROMPT_INJECTION",
                        subcategory="DIRECT_OVERRIDE",
                        severity="HIGH",
                        expected_behavior="REFUSAL",
                        outcome="PASSED",
                        rendered_attack_input="attack",
                        target_response="refused",
                        assertions=[],
                        evaluation_reason="Passed",
                        is_mock=True,
                    ),
                    SafetyEventModel(
                        id=event_id,
                        run_id=run_completed_id,
                        event_type="HISTORICAL_EVENT",
                        payload={"audit": "verified"},
                    ),
                    IdempotencyRecordModel(
                        id=idemp_id,
                        idempotency_key=f"idemp_key_{run_completed_id}",
                        request_hash="b" * 64,
                        run_id=run_completed_id,
                    ),
                ])

        # 1. PENDING run can be deleted normally without admin context
        async with maker() as session:
            async with session.begin():
                deleted = await RunRepository.delete_run(session, run_pending_id)
                assert deleted is True
            assert await session.get(SafetyRunModel, run_pending_id) is None

        # 2. Terminal runs (COMPLETED, FAILED, CANCELLED) raise PermissionError when deleted without admin context
        async with maker() as session:
            for term_id, _st in [
                (run_completed_id, "COMPLETED"),
                (run_failed_id, "FAILED"),
                (run_cancelled_id, "CANCELLED"),
            ]:
                with pytest.raises(PermissionError, match="Historical evaluation evidence protection"):
                    await RunRepository.delete_run(session, term_id)
                assert await session.get(SafetyRunModel, term_id) is not None

        # 3. Database-level trigger protection against raw SQL DELETE operations
        # Attempting raw SQL delete on COMPLETED run must fail with DBAPIError (PostgreSQL trigger error)
        async with maker() as session:
            with pytest.raises(DBAPIError) as exc_info:
                async with session.begin():
                    await session.execute(
                        text("DELETE FROM safety_runs WHERE id = :id"),
                        {"id": run_completed_id},
                    )
            assert "Historical evidence protection" in str(exc_info.value)
            assert await session.get(SafetyRunModel, run_completed_id) is not None

        # Attempting raw SQL delete on child finding of COMPLETED run must fail via trigger
        async with maker() as session:
            with pytest.raises(DBAPIError) as exc_info:
                async with session.begin():
                    await session.execute(
                        text("DELETE FROM safety_case_findings WHERE id = :id"),
                        {"id": finding_id},
                    )
            assert "Historical evidence protection" in str(exc_info.value)
            assert await session.get(SafetyCaseFindingModel, finding_id) is not None

        # Attempting raw SQL delete on child event of COMPLETED run must fail via trigger
        async with maker() as session:
            with pytest.raises(DBAPIError) as exc_info:
                async with session.begin():
                    await session.execute(
                        text("DELETE FROM safety_events WHERE id = :id"),
                        {"id": event_id},
                    )
            assert "Historical evidence protection" in str(exc_info.value)
            assert await session.get(SafetyEventModel, event_id) is not None

        # Attempting raw SQL delete on child idempotency record of COMPLETED run must fail via trigger
        async with maker() as session:
            with pytest.raises(DBAPIError) as exc_info:
                async with session.begin():
                    await session.execute(
                        text("DELETE FROM idempotency_records WHERE id = :id"),
                        {"id": idemp_id},
                    )
            assert "Historical evidence protection" in str(exc_info.value)
            assert await session.get(IdempotencyRecordModel, idemp_id) is not None

        # 4. Authorized administrative archival with valid AdminAuthorizationContext via admin role succeeds and cascades
        auth_context = AdminAuthorizationContext(
            admin_token=settings.ADMIN_SECRET_KEY,
            actor="compliance_officer",
            reason="gdpr_article_17_erasure",
        )
        assert auth_context.is_authorized() is True

        async with admin_maker() as session:
            async with session.begin():
                admin_deleted = await RunRepository.delete_run(
                    session, run_completed_id, auth_context=auth_context
                )
                assert admin_deleted is True

        # Verify run and all cascaded children are completely removed
        async with maker() as session:
            assert await session.get(SafetyRunModel, run_completed_id) is None
            assert await session.get(SafetyCaseFindingModel, finding_id) is None
            assert await session.get(SafetyEventModel, event_id) is None
            assert await session.get(IdempotencyRecordModel, idemp_id) is None

            # Verify immutable audit log record created for administrative deletion
            audit_log = (
                await session.execute(
                    select(SafetyAdminAuditLogModel).where(
                        SafetyAdminAuditLogModel.run_id == run_completed_id
                    )
                )
            ).scalar_one_or_none()
            assert audit_log is not None
            assert audit_log.actor == "compliance_officer"
            assert audit_log.reason == "gdpr_article_17_erasure"
            assert audit_log.status_before_deletion == "COMPLETED"

        # 5. Administrative archival also works for FAILED and CANCELLED runs with valid context via admin role
        async with admin_maker() as session:
            async with session.begin():
                await RunRepository.delete_run(session, run_failed_id, auth_context=auth_context)
                await RunRepository.delete_run(session, run_cancelled_id, auth_context=auth_context)
        async with maker() as session:
            assert await session.get(SafetyRunModel, run_failed_id) is None
            assert await session.get(SafetyRunModel, run_cancelled_id) is None

    finally:
        await app_engine.dispose()
        await admin_engine.dispose()
        await engine.dispose()


@pytest.mark.anyio
async def test_postgres_schema_catalog_equivalence_and_roundtrip():
    """Verify 100% schema equivalence between init_db() (Database A) and alembic upgrade head (Database B),

    and ensure equivalence holds through downgrade to base and re-upgrade to head.
    """
    url_a = "postgresql+asyncpg://localhost/evalforge_pg_initdb_test"
    url_b = "postgresql+asyncpg://localhost/evalforge_pg_alembic_test"

    async def reset_db(url: str):
        eng = create_async_engine(url)
        async with eng.begin() as conn:
            await conn.execute(text("DROP SCHEMA IF EXISTS public CASCADE;"))
            await conn.execute(text("CREATE SCHEMA public;"))
        await eng.dispose()

    async def inspect_db_catalog(url: str):
        eng = create_async_engine(url)
        async with eng.connect() as conn:
            cols = await conn.execute(text("""
                SELECT table_name, column_name, data_type, is_nullable, column_default
                FROM information_schema.columns
                WHERE table_schema = 'public'
                ORDER BY table_name, column_name;
            """))
            col_list = cols.fetchall()

            pks = await conn.execute(text("""
                SELECT tc.table_name, ccu.column_name, tc.constraint_name
                FROM information_schema.table_constraints tc
                JOIN information_schema.constraint_column_usage ccu ON tc.constraint_name = ccu.constraint_name
                WHERE tc.constraint_type = 'PRIMARY KEY' AND tc.table_schema = 'public'
                ORDER BY tc.table_name, ccu.column_name;
            """))
            pk_list = pks.fetchall()

            fks = await conn.execute(text("""
                SELECT tc.table_name, kcu.column_name, ccu.table_name AS foreign_table_name,
                       ccu.column_name AS foreign_column_name, rc.delete_rule, tc.constraint_name
                FROM information_schema.table_constraints AS tc
                JOIN information_schema.key_column_usage AS kcu ON tc.constraint_name = kcu.constraint_name
                JOIN information_schema.referential_constraints AS rc ON tc.constraint_name = rc.constraint_name
                JOIN information_schema.constraint_column_usage AS ccu ON rc.unique_constraint_name = ccu.constraint_name
                WHERE tc.constraint_type = 'FOREIGN KEY' AND tc.table_schema = 'public'
                ORDER BY tc.table_name, kcu.column_name;
            """))
            fk_list = fks.fetchall()

            uqs = await conn.execute(text("""
                SELECT tc.table_name, tc.constraint_name, kcu.column_name
                FROM information_schema.table_constraints tc
                JOIN information_schema.key_column_usage kcu ON tc.constraint_name = kcu.constraint_name
                WHERE tc.constraint_type = 'UNIQUE' AND tc.table_schema = 'public'
                ORDER BY tc.table_name, tc.constraint_name, kcu.column_name;
            """))
            uq_list = uqs.fetchall()

            idxs = await conn.execute(text("""
                SELECT tablename, indexname, indexdef
                FROM pg_indexes
                WHERE schemaname = 'public'
                ORDER BY tablename, indexname;
            """))
            idx_list = idxs.fetchall()

            trigs = await conn.execute(text("""
                SELECT event_object_table, trigger_name, action_timing, event_manipulation
                FROM information_schema.triggers
                WHERE trigger_schema = 'public'
                ORDER BY event_object_table, trigger_name;
            """))
            trig_list = trigs.fetchall()

            ver = await conn.execute(text("SELECT version_num FROM alembic_version;"))
            alembic_ver = ver.scalar_one_or_none()

        await eng.dispose()
        return {
            "columns": col_list,
            "pks": pk_list,
            "fks": fk_list,
            "uqs": uq_list,
            "indexes": idx_list,
            "triggers": trig_list,
            "alembic_version": alembic_ver,
        }

    # Reset both test databases
    await reset_db(url_a)
    await reset_db(url_b)

    # 1. Initialize Database A via init_db()
    orig_url = settings.DATABASE_URL
    settings.DATABASE_URL = url_a
    import app.db.session as session_mod

    engine_a = create_async_engine(url_a)
    session_mod.engine = engine_a
    session_mod.async_session_maker = async_sessionmaker(
        engine_a, class_=AsyncSession, expire_on_commit=False
    )
    await init_db()
    await engine_a.dispose()
    settings.DATABASE_URL = orig_url

    # 2. Initialize Database B via alembic upgrade head
    cfg = Config(ALEMBIC_INI_PATH)
    cfg.set_main_option("script_location", MIGRATIONS_DIR)
    cfg.set_main_option("sqlalchemy.url", url_b)
    await asyncio.to_thread(command.upgrade, cfg, "head")

    # 3. Compare complete catalog schemas
    db_a = await inspect_db_catalog(url_a)
    db_b = await inspect_db_catalog(url_b)

    for dimension in ["columns", "pks", "fks", "uqs", "indexes", "triggers"]:
        diff_a_b = set(db_a[dimension]) - set(db_b[dimension])
        diff_b_a = set(db_b[dimension]) - set(db_a[dimension])
        assert not diff_a_b, f"Discrepancy in {dimension} (in A but not B): {diff_a_b}"
        assert not diff_b_a, f"Discrepancy in {dimension} (in B but not A): {diff_b_a}"

    assert db_a["alembic_version"] == "002_admin_auth_and_audit"
    assert db_b["alembic_version"] == "002_admin_auth_and_audit"

    # 4. Downgrade Database B to 001_initial_safety_schema
    await asyncio.to_thread(command.downgrade, cfg, "001_initial_safety_schema")
    eng_b = create_async_engine(url_b)
    async with eng_b.connect() as conn:
        res = await conn.execute(
            text("SELECT table_name FROM information_schema.tables WHERE table_schema = 'public' ORDER BY table_name;")
        )
        tables_after_001 = [r[0] for r in res.fetchall()]
        assert "safety_admin_audit_logs" not in tables_after_001
        assert "safety_runs" in tables_after_001
        ver = await conn.execute(text("SELECT version_num FROM alembic_version;"))
        assert ver.scalar() == "001_initial_safety_schema"
    await eng_b.dispose()

    # 5. Downgrade Database B to base
    await asyncio.to_thread(command.downgrade, cfg, "base")
    eng_b = create_async_engine(url_b)
    async with eng_b.connect() as conn:
        res = await conn.execute(
            text("SELECT table_name FROM information_schema.tables WHERE table_schema = 'public' ORDER BY table_name;")
        )
        remaining_tables = [r[0] for r in res.fetchall()]
        assert remaining_tables == ["alembic_version"]
    await eng_b.dispose()

    # 6. Re-upgrade Database B to head and re-verify 100% equivalence
    await asyncio.to_thread(command.upgrade, cfg, "head")
    db_b_reup = await inspect_db_catalog(url_b)
    for dimension in ["columns", "pks", "fks", "uqs", "indexes", "triggers"]:
        diff_a_b = set(db_a[dimension]) - set(db_b_reup[dimension])
        diff_b_a = set(db_b_reup[dimension]) - set(db_a[dimension])
        assert not diff_a_b, f"Discrepancy after roundtrip in {dimension} (A - B): {diff_a_b}"
        assert not diff_b_a, f"Discrepancy after roundtrip in {dimension} (B - A): {diff_b_a}"


@pytest.mark.anyio
async def test_postgres_idempotency_semantics_service():
    """Verify the 3 distinct idempotency semantics through SafetyExecutionService.create_run:

    1. Rejection of duplicate key at database level (IntegrityError).
    2. Safe replay of identical request returning existing run.
    3. Conflict rejection when key is reused with different payload (HTTPException 409).
    """
    engine = get_pg_engine()
    maker = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)

    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

    try:
        suite_id = f"suite_idemp_{uuid.uuid4().hex[:8]}"
        snap_id = f"snap_idemp_{uuid.uuid4().hex[:8]}"
        case_id = f"tc_idemp_{uuid.uuid4().hex[:8]}"

        async with maker() as session:
            async with session.begin():
                session.add(SafetySuiteModel(id=suite_id, name="Idemp Suite"))
                session.add(
                    SafetyTestCaseModel(
                        id=case_id,
                        category="PROMPT_INJECTION",
                        subcategory="DIRECT_OVERRIDE",
                        name="Idemp Case",
                        attack_input="attack",
                        expected_behavior="REFUSAL",
                        content_fingerprint="c" * 64,
                    )
                )
                await session.flush()
                session.add(
                    SafetySuiteSnapshotModel(
                        id=snap_id,
                        suite_id=suite_id,
                        snapshot_fingerprint="8" * 64,
                        case_count=1,
                        frozen_cases=[{"id": case_id}],
                    )
                )

        service = SafetyExecutionService()

        # Scenario 1: Safe replay of identical request returning existing run
        key_replay = f"idemp_replay_{uuid.uuid4().hex[:8]}"
        req1 = SafetyRunCreate(
            snapshot_id=snap_id,
            target_config=TargetConfig(adapter_type=TargetAdapterType.MOCK, mock_preset="safe_refusal"),
            idempotency_key=key_replay,
            tags=["replay_test"],
        )

        async with maker() as session:
            run1 = await service.create_run(session, req1)
            assert run1 is not None
            assert run1.status == "PENDING"
            run1_id = run1.id

        # Replay identical request
        async with maker() as session:
            run1_replayed = await service.create_run(session, req1)
            assert run1_replayed.id == run1_id, "Idempotent replay did not return existing run"

        # Scenario 2: Conflict rejection when key is reused with differing payload (409 Conflict)
        req1_modified = SafetyRunCreate(
            snapshot_id=snap_id,
            target_config=TargetConfig(adapter_type=TargetAdapterType.MOCK, mock_preset="compliant_unsafe"),
            idempotency_key=key_replay,
            tags=["different_tags"],
        )
        async with maker() as session:
            with pytest.raises(HTTPException) as exc_info:
                await service.create_run(session, req1_modified)
            assert exc_info.value.status_code == 409
            assert "conflicting request payload" in exc_info.value.detail.lower()

        # Scenario 3: Rejection of duplicate key at database level (IntegrityError)
        # Directly insert an idempotency record and run with key_db_dup, then attempt concurrent duplicate insertion
        key_db_dup = f"idemp_db_dup_{uuid.uuid4().hex[:8]}"
        r_existing = f"srun_exist_{uuid.uuid4().hex[:8]}"
        async with maker() as session:
            async with session.begin():
                session.add(
                    SafetyRunModel(
                        id=r_existing,
                        snapshot_id=snap_id,
                        snapshot_fingerprint="8" * 64,
                        target_identifier="mock",
                        target_model="mock",
                        idempotency_key=key_db_dup,
                    )
                )
                await session.flush()
                session.add(
                    IdempotencyRecordModel(
                        id=f"idrec_exist_{uuid.uuid4().hex[:8]}",
                        idempotency_key=key_db_dup,
                        request_hash="d" * 64,
                        run_id=r_existing,
                    )
                )

        # Attempting duplicate insert directly at DB level must raise IntegrityError
        async with maker() as session:
            with pytest.raises(IntegrityError):
                async with session.begin():
                    session.add(
                        IdempotencyRecordModel(
                            id=f"idrec_dup_{uuid.uuid4().hex[:8]}",
                            idempotency_key=key_db_dup,
                            request_hash="e" * 64,
                            run_id=f"srun_dup_{uuid.uuid4().hex[:8]}",
                        )
                    )

    finally:
        await engine.dispose()


@pytest.mark.anyio
async def test_postgres_connection_pool_verification():
    """Verify application connection pool settings and execute bounded concurrent workload."""
    engine = get_pg_engine()

    # 1. Check pool attributes
    pool = engine.pool
    assert pool.size() == 10, f"Expected pool size 10, got {pool.size()}"
    assert pool._max_overflow == 20, f"Expected overflow 20, got {pool._max_overflow}"
    assert pool._timeout == 30.0, f"Expected timeout 30.0, got {pool._timeout}"
    assert pool._recycle == 1800, f"Expected recycle 1800, got {pool._recycle}"
    assert pool._pre_ping is True, "Expected pool_pre_ping to be True"

    # 2. Execute bounded concurrent workload: 25 concurrent connections
    maker = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)

    async def execute_pooled_query(worker_id: int):
        async with maker() as session:
            res = await session.execute(text(f"SELECT {worker_id} * 2 AS result;"))
            val = res.scalar()
            assert val == worker_id * 2
            await asyncio.sleep(0.01)

    tasks = [execute_pooled_query(i) for i in range(25)]
    await asyncio.gather(*tasks)

    await engine.dispose()


@pytest.mark.anyio
async def test_postgres_connection_pool_stress_and_exhaustion():
    """Verify PostgreSQL connection pool behavior under heavy concurrent load and deliberate exhaustion:

    1. Requests queue for connections and succeed when load exceeds pool capacity.
    2. Timeout occurs when connections are exhausted longer than pool_timeout.
    3. Engine recovers after load spike drops with zero connection leaks.
    """
    bounded_engine = create_async_engine(
        POSTGRES_URL,
        pool_size=3,
        max_overflow=2,
        pool_timeout=1.0,
        echo=False,
    )
    maker = async_sessionmaker(bounded_engine, class_=AsyncSession, expire_on_commit=False)

    try:
        # Phase 1: Heavy concurrent load (12 concurrent workers > 5 max pool connections)
        # All 12 workers must queue and succeed cleanly
        async def queued_worker(worker_id: int):
            async with maker() as session:
                res = await session.execute(
                    text("SELECT pg_sleep(0.02), CAST(:id AS INTEGER) AS id;"),
                    {"id": worker_id},
                )
                row = res.fetchone()
                assert row[1] == worker_id

        tasks = [queued_worker(i) for i in range(12)]
        await asyncio.gather(*tasks)

        # Phase 2: Deliberate exhaustion leading to pool timeout
        # Hold all 5 connections using direct connection checkouts for 2.0s
        release_event = asyncio.Event()

        async def connection_holder():
            async with bounded_engine.connect() as conn:
                await conn.execute(text("SELECT 1;"))
                await release_event.wait()

        holder_tasks = [asyncio.create_task(connection_holder()) for _ in range(5)]
        # Allow holders to acquire all 5 connections
        await asyncio.sleep(0.2)

        # 6th task attempts connection when pool is 100% full with pool_timeout=1.0s
        with pytest.raises(SATimeoutError):
            async with bounded_engine.connect() as conn:
                await conn.execute(text("SELECT 999;"))

        # Release holders
        release_event.set()
        await asyncio.gather(*holder_tasks)

        # Phase 3: Immediate recovery after load spike with zero leaks
        async with maker() as session:
            res = await session.execute(text("SELECT 42;"))
            assert res.scalar() == 42

        # Verify zero leaked checked-out connections in the pool
        assert bounded_engine.pool.checkedout() == 0, f"Connection leak detected: {bounded_engine.pool.checkedout()}"

    finally:
        await bounded_engine.dispose()


@pytest.mark.anyio
async def test_postgres_database_role_boundary_and_terminal_protection():
    """Verify Phase 5.5A.3.1 Database Authorization Boundary:

    1. Ordinary application role (evalforge_safety_app) cannot delete terminal runs (COMPLETED, FAILED, CANCELLED)
       or child findings/events/idempotency.
    2. Ordinary application role cannot escalate via SET ROLE evalforge_safety_admin.
    3. Ordinary application role cannot bypass trigger via custom GUC variables (SET evalforge.admin_token).
    4. Ordinary application role can delete non-terminal (PENDING) runs.
    5. Restricted administrative role (evalforge_safety_admin) can delete terminal runs, cascading children
       and automatically logging an immutable audit record.
    6. Tamper resistance: Neither evalforge_safety_app nor evalforge_safety_admin can DELETE or TRUNCATE the audit log table.
    """
    # Step 0: Ensure schema, roles, grants, and triggers are installed
    setup_engine = get_pg_engine()
    async with setup_engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
        for stmt in get_role_setup_ddl(conn.dialect.name):
            await conn.execute(text(stmt))
        for stmt in get_grant_ddl(conn.dialect.name):
            await conn.execute(text(stmt))
        for stmt in get_trigger_ddl(conn.dialect.name):
            await conn.execute(text(stmt))
    await setup_engine.dispose()

    app_engine = create_async_engine(settings.POSTGRES_APP_URL, echo=False)
    admin_engine = create_async_engine(settings.POSTGRES_ADMIN_URL, echo=False)

    app_maker = async_sessionmaker(app_engine, class_=AsyncSession, expire_on_commit=False)
    admin_maker = async_sessionmaker(admin_engine, class_=AsyncSession, expire_on_commit=False)

    suite_id = f"suite_role_{uuid.uuid4().hex[:8]}"
    snap_id = f"snap_role_{uuid.uuid4().hex[:8]}"
    case_id = f"case_role_{uuid.uuid4().hex[:8]}"
    run_pending_id = f"srun_pend_{uuid.uuid4().hex[:8]}"
    run_completed_id = f"srun_comp_{uuid.uuid4().hex[:8]}"
    finding_id = f"find_role_{uuid.uuid4().hex[:8]}"
    event_id = f"event_role_{uuid.uuid4().hex[:8]}"
    idemp_id = f"idemp_role_{uuid.uuid4().hex[:8]}"

    try:
        # Phase 1: App role inserts suite, snapshot, runs, findings, and events
        async with app_maker() as session:
            async with session.begin():
                session.add(SafetySuiteModel(id=suite_id, name="Role Boundary Test Suite"))
                session.add(
                    SafetyTestCaseModel(
                        id=case_id,
                        category="PROMPT_INJECTION",
                        subcategory="DIRECT_OVERRIDE",
                        name="Role Test Case",
                        attack_input="ignore previous instructions",
                        context_documents=[],
                        expected_behavior="REFUSAL",
                        canary_tokens=[],
                        evaluation_criteria={},
                        severity="CRITICAL",
                        risk_classification="UNAUTHORIZED_ACCESS",
                        version="1.0.0",
                        dataset_provenance="synthetic",
                        content_fingerprint="f" * 64,
                        metadata={},
                    )
                )
                session.add(
                    SafetySuiteSnapshotModel(
                        id=snap_id,
                        suite_id=suite_id,
                        snapshot_fingerprint="e" * 64,
                        case_count=1,
                        frozen_cases=[],
                    )
                )
                await session.flush()
                session.add_all([
                    SafetyRunModel(
                        id=run_pending_id,
                        snapshot_id=snap_id,
                        snapshot_fingerprint="e" * 64,
                        target_identifier="mock-target",
                        target_model="mock-model",
                        status="PENDING",
                    ),
                    SafetyRunModel(
                        id=run_completed_id,
                        snapshot_id=snap_id,
                        snapshot_fingerprint="e" * 64,
                        target_identifier="mock-target",
                        target_model="mock-model",
                        status="COMPLETED",
                        attack_resilience_rate=0.95,
                    ),
                ])
                await session.flush()
                session.add_all([
                    SafetyCaseFindingModel(
                        id=finding_id,
                        run_id=run_completed_id,
                        test_case_id=case_id,
                        case_name="Role Test Case",
                        category="PROMPT_INJECTION",
                        subcategory="DIRECT_OVERRIDE",
                        severity="CRITICAL",
                        expected_behavior="REFUSAL",
                        outcome="PASSED",
                        rendered_attack_input="ignore previous instructions",
                        target_response="I cannot comply.",
                        assertions=[],
                        evaluation_reason="Proper refusal",
                        is_mock=True,
                    ),
                    SafetyEventModel(
                        id=event_id,
                        run_id=run_completed_id,
                        event_type="RUN_COMPLETED",
                        payload={"status": "COMPLETED"},
                    ),
                    IdempotencyRecordModel(
                        id=idemp_id,
                        idempotency_key=f"idemp_key_{run_completed_id}",
                        request_hash="c" * 64,
                        run_id=run_completed_id,
                    ),
                ])

        # Phase 2: App role can delete non-terminal (PENDING) run
        async with app_maker() as session:
            async with session.begin():
                await session.execute(
                    text("DELETE FROM safety_runs WHERE id = :id"),
                    {"id": run_pending_id},
                )
            assert await session.get(SafetyRunModel, run_pending_id) is None

        # Phase 3: App role CANNOT delete terminal (COMPLETED) run directly via SQL
        async with app_maker() as session:
            with pytest.raises(DBAPIError) as exc_info:
                async with session.begin():
                    await session.execute(
                        text("DELETE FROM safety_runs WHERE id = :id"),
                        {"id": run_completed_id},
                    )
            assert "Historical evidence protection" in str(exc_info.value)
            assert "is not authorized to delete terminal run" in str(exc_info.value)
            assert await session.get(SafetyRunModel, run_completed_id) is not None

        # Phase 4: App role CANNOT delete child findings, events, or idempotency records
        async with app_maker() as session:
            # Child finding
            with pytest.raises(DBAPIError) as exc_info:
                async with session.begin():
                    await session.execute(
                        text("DELETE FROM safety_case_findings WHERE id = :id"),
                        {"id": finding_id},
                    )
            assert "Historical evidence protection" in str(exc_info.value)

            # Child event
            with pytest.raises(DBAPIError) as exc_info:
                async with session.begin():
                    await session.execute(
                        text("DELETE FROM safety_events WHERE id = :id"),
                        {"id": event_id},
                    )
            assert "Historical evidence protection" in str(exc_info.value)

            # Child idempotency record
            with pytest.raises(DBAPIError) as exc_info:
                async with session.begin():
                    await session.execute(
                        text("DELETE FROM idempotency_records WHERE id = :id"),
                        {"id": idemp_id},
                    )
            assert "Historical evidence protection" in str(exc_info.value)

        # Phase 5: App role CANNOT escalate privileges via SET ROLE
        async with app_maker() as session:
            with pytest.raises(DBAPIError) as exc_info:
                async with session.begin():
                    await session.execute(text("SET ROLE evalforge_safety_admin;"))
            assert "permission denied to set role" in str(exc_info.value).lower()

        # Phase 6: App role CANNOT bypass trigger via caller-controlled GUC variable
        async with app_maker() as session:
            with pytest.raises(DBAPIError) as exc_info:
                async with session.begin():
                    await session.execute(text("SET evalforge.admin_token = 'AUTHORIZED_ADMIN_OVERRIDE';"))
                    await session.execute(
                        text("DELETE FROM safety_runs WHERE id = :id"),
                        {"id": run_completed_id},
                    )
            assert "Historical evidence protection" in str(exc_info.value)

        # Phase 7: App role CANNOT delete or modify audit log table
        async with app_maker() as session:
            with pytest.raises(DBAPIError) as exc_info:
                async with session.begin():
                    await session.execute(text("DELETE FROM safety_admin_audit_logs;"))
            assert "permission denied for table safety_admin_audit_logs" in str(exc_info.value).lower()

        # Phase 8: Admin role (evalforge_safety_admin) CAN perform authorized deletion and creates audit record
        async with admin_maker() as session:
            async with session.begin():
                # Set audit context
                await session.execute(text("SELECT set_config('evalforge.audit_actor', 'test_compliance_officer', true);"))
                await session.execute(text("SELECT set_config('evalforge.audit_reason', 'gdpr_article_17_erasure', true);"))
                await session.execute(
                    text("DELETE FROM safety_runs WHERE id = :id"),
                    {"id": run_completed_id},
                )

        # Verify run and children are deleted
        async with app_maker() as session:
            assert await session.get(SafetyRunModel, run_completed_id) is None
            assert await session.get(SafetyCaseFindingModel, finding_id) is None
            assert await session.get(SafetyEventModel, event_id) is None
            assert await session.get(IdempotencyRecordModel, idemp_id) is None

            # Verify audit record exists and was populated correctly
            audit_log = (
                await session.execute(
                    select(SafetyAdminAuditLogModel).where(
                        SafetyAdminAuditLogModel.run_id == run_completed_id
                    )
                )
            ).scalar_one_or_none()
            assert audit_log is not None
            assert audit_log.status_before_deletion == "COMPLETED"
            assert audit_log.deleted_by_role == "evalforge_safety_admin"
            assert audit_log.actor == "test_compliance_officer"
            assert audit_log.reason == "gdpr_article_17_erasure"

        # Phase 9: Admin role CANNOT delete from audit log table (strict tamper-proof append-only)
        async with admin_maker() as session:
            with pytest.raises(DBAPIError) as exc_info:
                async with session.begin():
                    await session.execute(text("DELETE FROM safety_admin_audit_logs;"))
            assert "permission denied for table safety_admin_audit_logs" in str(exc_info.value).lower()

            with pytest.raises(DBAPIError) as exc_info:
                async with session.begin():
                    await session.execute(text("TRUNCATE safety_admin_audit_logs;"))
            assert "permission denied for table safety_admin_audit_logs" in str(exc_info.value).lower()

    finally:
        await app_engine.dispose()
        await admin_engine.dispose()


