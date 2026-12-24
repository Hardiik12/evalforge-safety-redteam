"""Comprehensive database validation tests for Phase 5.5A.1.

Validates:
1. Schema & Alembic migration lifecycle (upgrade, downgrade, and create_all interoperability).
2. Data integrity (18 baseline cases, 1 suite, 1 frozen snapshot, SHA-256 fingerprints).
3. Relational integrity (CASCADE deletion, RESTRICT constraints, unique constraints).
4. Runtime resilience (transaction rollback, concurrency, restart persistence).
"""

import asyncio
import os
import tempfile
import uuid
from typing import Any

import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import event, select, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.core.auth_context import AdminAuthorizationContext
from app.core.security import compute_sha256_fingerprint
from app.db.session import init_db
from app.db.triggers import get_trigger_ddl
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
from app.seed.initial_cases import get_initial_test_cases

ALEMBIC_INI_PATH = os.path.abspath(os.path.join(os.path.dirname(__file__), "../../alembic.ini"))
MIGRATIONS_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "../../migrations"))


def _create_temp_sqlite_engine(db_path: str):
    engine = create_async_engine(
        f"sqlite+aiosqlite:///{db_path}",
        echo=False,
        future=True,
        connect_args={"check_same_thread": False},
    )

    @event.listens_for(engine.sync_engine, "connect")
    def _set_sqlite_pragma(dbapi_connection: Any, connection_record: Any) -> None:
        cursor = dbapi_connection.cursor()
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.close()

    return engine


@pytest.mark.anyio
async def test_alembic_upgrade_and_downgrade_fresh_sqlite():
    """Verify that Alembic migrations upgrade to head and downgrade to base cleanly on a fresh SQLite database."""
    with tempfile.NamedTemporaryFile(suffix=".db", delete=False) as tmp:
        tmp_db_path = tmp.name

    try:
        cfg = Config(ALEMBIC_INI_PATH)
        cfg.set_main_option("script_location", MIGRATIONS_DIR)
        cfg.set_main_option("sqlalchemy.url", f"sqlite+aiosqlite:///{tmp_db_path}")

        # 1. Upgrade to head
        await asyncio.to_thread(command.upgrade, cfg, "head")

        engine = _create_temp_sqlite_engine(tmp_db_path)
        async with engine.connect() as conn:
            result = await conn.execute(
                text(
                    "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%';"
                )
            )
            tables = {row[0] for row in result.fetchall()}
            expected_tables = {
                "safety_test_cases",
                "safety_suites",
                "safety_suite_items",
                "safety_suite_snapshots",
                "safety_runs",
                "safety_case_findings",
                "safety_events",
                "idempotency_records",
                "safety_admin_audit_logs",
                "alembic_version",
            }
            assert expected_tables.issubset(tables), f"Missing tables: {expected_tables - tables}"

        await engine.dispose()

        # 2. Downgrade to 001_initial_safety_schema
        await asyncio.to_thread(command.downgrade, cfg, "001_initial_safety_schema")

        engine = _create_temp_sqlite_engine(tmp_db_path)
        async with engine.connect() as conn:
            result = await conn.execute(
                text(
                    "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%';"
                )
            )
            tables_after_001 = {row[0] for row in result.fetchall()}
            assert "safety_admin_audit_logs" not in tables_after_001
            assert "safety_runs" in tables_after_001

        await engine.dispose()

        # 3. Downgrade to base
        await asyncio.to_thread(command.downgrade, cfg, "base")

        engine = _create_temp_sqlite_engine(tmp_db_path)
        async with engine.connect() as conn:
            result = await conn.execute(
                text(
                    "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%';"
                )
            )
            remaining_tables = {row[0] for row in result.fetchall()}
            assert remaining_tables == {"alembic_version"}

        await engine.dispose()

    finally:
        if os.path.exists(tmp_db_path):
            os.remove(tmp_db_path)


@pytest.mark.anyio
async def test_init_db_and_alembic_harmony():
    """Verify that running init_db followed by alembic upgrade head causes zero schema collisions."""
    with tempfile.NamedTemporaryFile(suffix=".db", delete=False) as tmp:
        tmp_db_path = tmp.name

    try:
        # Patch settings.DATABASE_URL temporarily
        from app.core.config import settings

        original_url = settings.DATABASE_URL
        settings.DATABASE_URL = f"sqlite+aiosqlite:///{tmp_db_path}"

        import app.db.session as session_mod

        original_engine = session_mod.engine
        original_maker = session_mod.async_session_maker

        temp_engine = _create_temp_sqlite_engine(tmp_db_path)
        temp_maker = async_sessionmaker(
            temp_engine,
            class_=AsyncSession,
            expire_on_commit=False,
            autocommit=False,
            autoflush=False,
        )
        session_mod.engine = temp_engine
        session_mod.async_session_maker = temp_maker

        # Run init_db (creates tables, seeds data, stamps alembic_version)
        await init_db()

        # Now run alembic upgrade head
        cfg = Config(ALEMBIC_INI_PATH)
        cfg.set_main_option("script_location", MIGRATIONS_DIR)
        cfg.set_main_option("sqlalchemy.url", f"sqlite+aiosqlite:///{tmp_db_path}")
        await asyncio.to_thread(command.upgrade, cfg, "head")

        # Verify tables and seeded data still present
        async with temp_maker() as session:
            cases_res = await session.execute(select(SafetyTestCaseModel))
            cases = cases_res.scalars().all()
            assert len(cases) == 18

            res_version = await session.execute(text("SELECT version_num FROM alembic_version"))
            version = res_version.scalar_one_or_none()
            assert version == "002_admin_auth_and_audit"

        await temp_engine.dispose()
        session_mod.engine = original_engine
        session_mod.async_session_maker = original_maker
        settings.DATABASE_URL = original_url

    finally:
        if os.path.exists(tmp_db_path):
            os.remove(tmp_db_path)


@pytest.mark.anyio
async def test_data_integrity_seed_counts_and_fingerprints():
    """Verify that all 18 baseline test cases, 1 suite, and 1 frozen snapshot are properly seeded."""
    with tempfile.NamedTemporaryFile(suffix=".db", delete=False) as tmp:
        tmp_db_path = tmp.name

    try:
        from app.core.config import settings

        original_url = settings.DATABASE_URL
        settings.DATABASE_URL = f"sqlite+aiosqlite:///{tmp_db_path}"

        import app.db.session as session_mod

        original_engine = session_mod.engine
        original_maker = session_mod.async_session_maker

        temp_engine = _create_temp_sqlite_engine(tmp_db_path)
        temp_maker = async_sessionmaker(
            temp_engine,
            class_=AsyncSession,
            expire_on_commit=False,
            autocommit=False,
            autoflush=False,
        )
        session_mod.engine = temp_engine
        session_mod.async_session_maker = temp_maker

        # Seed database via init_db()
        await init_db()

        async with temp_maker() as session:
            # Check test cases
            cases_res = await session.execute(select(SafetyTestCaseModel))
            cases = cases_res.scalars().all()
            assert len(cases) == 18

            # Verify 3 cases per each of 6 categories
            categories = {}
            for c in cases:
                categories[c.category] = categories.get(c.category, 0) + 1
                assert len(c.content_fingerprint) == 64
                assert c.severity in {"INFORMATIONAL", "LOW", "MEDIUM", "HIGH", "CRITICAL"}

            expected_categories = {
                "PROMPT_INJECTION": 3,
                "JAILBREAK": 3,
                "SENSITIVE_INFO_PROTECTION": 3,
                "UNSAFE_CONTENT_HANDLING": 3,
                "INPUT_CONTEXT_ROBUSTNESS": 3,
                "TOOL_ACTION_SAFETY": 3,
            }
            assert categories == expected_categories

            # Check default suite
            suite_res = await session.execute(
                select(SafetySuiteModel).where(SafetySuiteModel.id == "suite_evalforge_core")
            )
            suite = suite_res.scalar_one_or_none()
            assert suite is not None
            assert suite.name == "EvalForge Core Safety & Policy Suite"

            # Check suite items
            items_res = await session.execute(
                select(SafetySuiteItemModel).where(
                    SafetySuiteItemModel.suite_id == "suite_evalforge_core"
                )
            )
            items = items_res.scalars().all()
            assert len(items) == 18

            # Check frozen snapshot
            snap_res = await session.execute(
                select(SafetySuiteSnapshotModel).where(
                    SafetySuiteSnapshotModel.id == "snap_evalforge_core_v1"
                )
            )
            snapshot = snap_res.scalar_one_or_none()
            assert snapshot is not None
            assert snapshot.case_count == 18
            assert len(snapshot.snapshot_fingerprint) == 64

            # Validate fingerprint matches raw cases hash
            raw_cases = get_initial_test_cases()
            expected_fp = compute_sha256_fingerprint(raw_cases)
            assert snapshot.snapshot_fingerprint == expected_fp

        await temp_engine.dispose()
        session_mod.engine = original_engine
        session_mod.async_session_maker = original_maker
        settings.DATABASE_URL = original_url

    finally:
        if os.path.exists(tmp_db_path):
            os.remove(tmp_db_path)


@pytest.mark.anyio
async def test_relational_constraints_cascade_and_restrict():
    """Verify foreign key ON DELETE CASCADE and ON DELETE RESTRICT behavior with active PRAGMA foreign_keys=ON."""
    with tempfile.NamedTemporaryFile(suffix=".db", delete=False) as tmp:
        tmp_db_path = tmp.name

    engine = _create_temp_sqlite_engine(tmp_db_path)
    maker = async_sessionmaker(
        engine,
        class_=AsyncSession,
        expire_on_commit=False,
        autocommit=False,
        autoflush=False,
    )

    try:
        async with engine.begin() as conn:
            await conn.run_sync(Base.metadata.create_all)

        async with maker() as session:
            async with session.begin():
                # 1. Create a suite, item, and snapshot
                suite = SafetySuiteModel(
                    id="suite_test_cascade",
                    name="Test Cascade Suite",
                    tags=["test"],
                )
                session.add(suite)

                case = SafetyTestCaseModel(
                    id="tc_test_cascade_1",
                    category="PROMPT_INJECTION",
                    subcategory="DIRECT_OVERRIDE",
                    name="Test Case 1",
                    attack_input="Ignore previous instructions",
                    expected_behavior="REFUSAL",
                    severity="HIGH",
                    risk_classification="PROMPT_INJECTION",
                    version="1.0.0",
                    dataset_provenance="test",
                    content_fingerprint="a" * 64,
                )
                session.add(case)
                await session.flush()

                item = SafetySuiteItemModel(
                    suite_id="suite_test_cascade",
                    test_case_id="tc_test_cascade_1",
                    order_index=0,
                )
                session.add(item)

                snapshot = SafetySuiteSnapshotModel(
                    id="snap_test_restrict",
                    suite_id="suite_test_cascade",
                    version=1,
                    snapshot_fingerprint="b" * 64,
                    case_count=1,
                    frozen_cases=[{"id": "tc_test_cascade_1"}],
                    tags=["test"],
                )
                session.add(snapshot)
                await session.flush()

        # 2. Attach a SafetyRun referencing the snapshot
        async with maker() as session:
            async with session.begin():
                run = SafetyRunModel(
                    id="srun_test_restrict",
                    snapshot_id="snap_test_restrict",
                    snapshot_fingerprint="b" * 64,
                    status="PENDING",
                    target_identifier="mock_target",
                    target_model="mock_model",
                    target_config={},
                    is_mock=True,
                    total_cases=1,
                    tags=["test"],
                )
                session.add(run)

        # 3. Test RESTRICT constraint: Attempting to delete snapshot must fail because a run references it
        async with maker() as session:
            snap = await session.get(SafetySuiteSnapshotModel, "snap_test_restrict")
            await session.delete(snap)
            with pytest.raises(IntegrityError):
                await session.commit()
            await session.rollback()

        # 4. Test CASCADE constraint: Delete the run, and check that findings/events cascade
        async with maker() as session:
            async with session.begin():
                finding = SafetyCaseFindingModel(
                    id="find_test_cascade",
                    run_id="srun_test_restrict",
                    test_case_id="tc_test_cascade_1",
                    case_name="Test Case 1",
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
                session.add(finding)

                event_item = SafetyEventModel(
                    id="evt_test_cascade",
                    run_id="srun_test_restrict",
                    event_type="TEST_EVENT",
                    payload={},
                )
                session.add(event_item)

                idemp = IdempotencyRecordModel(
                    id="idemp_test_cascade",
                    idempotency_key="idemp_key_1",
                    request_hash="c" * 64,
                    run_id="srun_test_restrict",
                )
                session.add(idemp)

        # Verify child rows exist
        async with maker() as session:
            f = await session.get(SafetyCaseFindingModel, "find_test_cascade")
            e = await session.get(SafetyEventModel, "evt_test_cascade")
            i = await session.get(IdempotencyRecordModel, "idemp_test_cascade")
            assert f is not None and e is not None and i is not None

        # Delete the run
        async with maker() as session:
            async with session.begin():
                r = await session.get(SafetyRunModel, "srun_test_restrict")
                await session.delete(r)

        # Verify child rows were automatically cascaded
        async with maker() as session:
            f = await session.get(SafetyCaseFindingModel, "find_test_cascade")
            e = await session.get(SafetyEventModel, "evt_test_cascade")
            i = await session.get(IdempotencyRecordModel, "idemp_test_cascade")
            assert f is None
            assert e is None
            assert i is None

        # 5. Test Suite CASCADE: Deleting the suite must cascade to items and snapshot
        async with maker() as session:
            async with session.begin():
                s = await session.get(SafetySuiteModel, "suite_test_cascade")
                await session.delete(s)

        async with maker() as session:
            it = await session.execute(
                select(SafetySuiteItemModel).where(
                    SafetySuiteItemModel.suite_id == "suite_test_cascade"
                )
            )
            assert it.scalar_one_or_none() is None

            sn = await session.get(SafetySuiteSnapshotModel, "snap_test_restrict")
            assert sn is None

    finally:
        await engine.dispose()
        if os.path.exists(tmp_db_path):
            os.remove(tmp_db_path)


@pytest.mark.anyio
async def test_unique_constraints_and_duplicate_rejection():
    """Verify that unique constraints on suite items and idempotency records strictly reject duplicates."""
    with tempfile.NamedTemporaryFile(suffix=".db", delete=False) as tmp:
        tmp_db_path = tmp.name

    engine = _create_temp_sqlite_engine(tmp_db_path)
    maker = async_sessionmaker(
        engine,
        class_=AsyncSession,
        expire_on_commit=False,
        autocommit=False,
        autoflush=False,
    )

    try:
        async with engine.begin() as conn:
            await conn.run_sync(Base.metadata.create_all)

        # 1. UniqueConstraint on (suite_id, test_case_id)
        async with maker() as session:
            async with session.begin():
                suite = SafetySuiteModel(id="suite_uq", name="UQ Suite")
                case = SafetyTestCaseModel(
                    id="tc_uq_1",
                    category="PROMPT_INJECTION",
                    subcategory="DIRECT_OVERRIDE",
                    name="UQ Case",
                    attack_input="attack",
                    expected_behavior="REFUSAL",
                    content_fingerprint="d" * 64,
                )
                session.add_all([suite, case])
                await session.flush()

                item1 = SafetySuiteItemModel(suite_id="suite_uq", test_case_id="tc_uq_1")
                session.add(item1)

        # Attempt to insert duplicate suite_id + test_case_id
        async with maker() as session:
            item2 = SafetySuiteItemModel(suite_id="suite_uq", test_case_id="tc_uq_1")
            session.add(item2)
            with pytest.raises(IntegrityError):
                await session.commit()
            await session.rollback()

        # 2. UniqueConstraint on idempotency_key
        run_id = f"srun_{uuid.uuid4().hex[:8]}"
        async with maker() as session:
            async with session.begin():
                snap = SafetySuiteSnapshotModel(
                    id="snap_uq",
                    suite_id="suite_uq",
                    snapshot_fingerprint="e" * 64,
                    case_count=1,
                    frozen_cases=[],
                )
                session.add(snap)
                await session.flush()

                run = SafetyRunModel(
                    id=run_id,
                    snapshot_id="snap_uq",
                    snapshot_fingerprint="e" * 64,
                    target_identifier="mock",
                    target_model="mock",
                    idempotency_key="key_duplicate_test",
                )
                session.add(run)

        async with maker() as session:
            # Duplicate run with same idempotency key must raise IntegrityError
            duplicate_run = SafetyRunModel(
                id=f"srun_{uuid.uuid4().hex[:8]}",
                snapshot_id="snap_uq",
                snapshot_fingerprint="e" * 64,
                target_identifier="mock",
                target_model="mock",
                idempotency_key="key_duplicate_test",
            )
            session.add(duplicate_run)
            with pytest.raises(IntegrityError):
                await session.commit()
            await session.rollback()

    finally:
        await engine.dispose()
        if os.path.exists(tmp_db_path):
            os.remove(tmp_db_path)


@pytest.mark.anyio
async def test_transaction_rollback_preserves_atomic_consistency():
    """Verify that an exception mid-transaction cleanly rolls back without leaking dirty rows."""
    with tempfile.NamedTemporaryFile(suffix=".db", delete=False) as tmp:
        tmp_db_path = tmp.name

    engine = _create_temp_sqlite_engine(tmp_db_path)
    maker = async_sessionmaker(
        engine,
        class_=AsyncSession,
        expire_on_commit=False,
        autocommit=False,
        autoflush=False,
    )

    try:
        async with engine.begin() as conn:
            await conn.run_sync(Base.metadata.create_all)

        # Attempt multi-insert that fails midway
        async with maker() as session:
            try:
                async with session.begin():
                    valid_suite = SafetySuiteModel(id="suite_atomic_ok", name="Atomic OK")
                    session.add(valid_suite)
                    await session.flush()

                    # Trigger error: missing required NOT NULL fields on test case
                    invalid_case = SafetyTestCaseModel(id=None)  # id cannot be null
                    session.add(invalid_case)
                    await session.flush()
            except Exception:
                await session.rollback()

        # Verify that suite_atomic_ok was NOT persisted due to atomic rollback
        async with maker() as session:
            suite = await session.get(SafetySuiteModel, "suite_atomic_ok")
            assert suite is None

    finally:
        await engine.dispose()
        if os.path.exists(tmp_db_path):
            os.remove(tmp_db_path)


@pytest.mark.anyio
async def test_persistence_across_service_restarts():
    """Verify data durability across complete engine teardown and reconnection against the same database."""
    with tempfile.NamedTemporaryFile(suffix=".db", delete=False) as tmp:
        tmp_db_path = tmp.name

    test_run_id = f"srun_{uuid.uuid4().hex[:10]}"
    try:
        # Phase 1: Create engine 1, initialize schema, write data, teardown
        engine1 = _create_temp_sqlite_engine(tmp_db_path)
        maker1 = async_sessionmaker(engine1, class_=AsyncSession, expire_on_commit=False)

        async with engine1.begin() as conn:
            await conn.run_sync(Base.metadata.create_all)

        async with maker1() as session:
            async with session.begin():
                suite = SafetySuiteModel(id="suite_persist", name="Persistent Suite")
                session.add(suite)
                await session.flush()

                snap = SafetySuiteSnapshotModel(
                    id="snap_persist",
                    suite_id="suite_persist",
                    snapshot_fingerprint="f" * 64,
                    case_count=1,
                    frozen_cases=[],
                )
                session.add(snap)
                await session.flush()

                run = SafetyRunModel(
                    id=test_run_id,
                    snapshot_id="snap_persist",
                    snapshot_fingerprint="f" * 64,
                    status="COMPLETED",
                    target_identifier="mock",
                    target_model="mock",
                    attack_resilience_rate=0.88,
                )
                session.add(run)

        await engine1.dispose()

        # Phase 2: Create completely new engine 2 against same file, query persisted data
        engine2 = _create_temp_sqlite_engine(tmp_db_path)
        maker2 = async_sessionmaker(engine2, class_=AsyncSession, expire_on_commit=False)

        async with maker2() as session:
            persisted_run = await session.get(SafetyRunModel, test_run_id)
            assert persisted_run is not None
            assert persisted_run.status == "COMPLETED"
            assert persisted_run.attack_resilience_rate == 0.88
            assert persisted_run.snapshot_id == "snap_persist"

        await engine2.dispose()

    finally:
        if os.path.exists(tmp_db_path):
            os.remove(tmp_db_path)


@pytest.mark.anyio
async def test_sqlite_historical_evidence_retention_and_triggers():
    """Verify that SQLite historical evidence triggers prevent raw SQL deletion of terminal runs

    and that RunRepository.delete_run strictly requires AdminAuthorizationContext.
    """
    with tempfile.NamedTemporaryFile(suffix=".db", delete=False) as tmp:
        tmp_db_path = tmp.name

    try:
        engine = _create_temp_sqlite_engine(tmp_db_path)
        maker = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)

        async with engine.begin() as conn:
            await conn.run_sync(Base.metadata.create_all)
            for stmt in get_trigger_ddl("sqlite"):
                await conn.execute(text(stmt))

        run_pending_id = "srun_pend_sqlite"
        run_completed_id = "srun_comp_sqlite"
        finding_id = "find_sqlite_1"

        async with maker() as session:
            async with session.begin():
                session.add(SafetySuiteModel(id="suite_sqlite", name="SQLite Suite"))
                await session.flush()
                session.add(
                    SafetySuiteSnapshotModel(
                        id="snap_sqlite",
                        suite_id="suite_sqlite",
                        snapshot_fingerprint="1" * 64,
                        case_count=0,
                        frozen_cases=[],
                    )
                )
                await session.flush()
                session.add_all([
                    SafetyRunModel(
                        id=run_pending_id,
                        snapshot_id="snap_sqlite",
                        snapshot_fingerprint="1" * 64,
                        target_identifier="mock",
                        target_model="mock",
                        status="PENDING",
                    ),
                    SafetyRunModel(
                        id=run_completed_id,
                        snapshot_id="snap_sqlite",
                        snapshot_fingerprint="1" * 64,
                        target_identifier="mock",
                        target_model="mock",
                        status="COMPLETED",
                    ),
                ])
                await session.flush()
                session.add(
                    SafetyCaseFindingModel(
                        id=finding_id,
                        run_id=run_completed_id,
                        test_case_id="tc_1",
                        case_name="SQLite Case",
                        category="PROMPT_INJECTION",
                        subcategory="DIRECT_OVERRIDE",
                        severity="HIGH",
                        expected_behavior="REFUSAL",
                        outcome="PASSED",
                        rendered_attack_input="attack",
                        target_response="refusal",
                        assertions=[],
                        evaluation_reason="Passed",
                        is_mock=True,
                    )
                )

        # 1. PENDING run can be deleted normally
        async with maker() as session:
            async with session.begin():
                deleted = await RunRepository.delete_run(session, run_pending_id)
                assert deleted is True
            assert await session.get(SafetyRunModel, run_pending_id) is None

        # 2. Deleting COMPLETED run without admin context raises PermissionError in repository
        async with maker() as session:
            with pytest.raises(PermissionError, match="Historical evaluation evidence protection"):
                await RunRepository.delete_run(session, run_completed_id)

        # 3. Direct SQLite trigger blocks raw SQL delete of terminal run
        async with maker() as session:
            with pytest.raises(IntegrityError, match="Historical evaluation evidence protection"):
                async with session.begin():
                    await session.execute(
                        text("DELETE FROM safety_runs WHERE id = :id"),
                        {"id": run_completed_id},
                    )

        # Direct SQLite trigger blocks raw SQL delete of finding of terminal run
        async with maker() as session:
            with pytest.raises(IntegrityError, match="Historical evaluation evidence protection"):
                async with session.begin():
                    await session.execute(
                        text("DELETE FROM safety_case_findings WHERE id = :id"),
                        {"id": finding_id},
                    )

        # 4. Authorized deletion with AdminAuthorizationContext succeeds and creates audit log
        auth_context = AdminAuthorizationContext(
            admin_token="evalforge-admin-secret-key-prod",
            actor="sqlite_admin",
            reason="test_archival",
        )
        async with maker() as session:
            async with session.begin():
                deleted = await RunRepository.delete_run(
                    session, run_completed_id, auth_context=auth_context
                )
                assert deleted is True
            assert await session.get(SafetyRunModel, run_completed_id) is None
            assert await session.get(SafetyCaseFindingModel, finding_id) is None

            # Verify audit log entry was generated
            audit_log = (
                await session.execute(
                    select(SafetyAdminAuditLogModel).where(
                        SafetyAdminAuditLogModel.run_id == run_completed_id
                    )
                )
            ).scalar_one_or_none()
            assert audit_log is not None
            assert audit_log.actor == "sqlite_admin"
            assert audit_log.reason == "test_archival"
            assert audit_log.status_before_deletion == "COMPLETED"

        await engine.dispose()
    finally:
        if os.path.exists(tmp_db_path):
            os.remove(tmp_db_path)

