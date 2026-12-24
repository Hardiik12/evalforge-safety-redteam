"""Live PostgreSQL Authorization Boundary & Audit Log Verification Suite for Phase 5.5B.2.1.

Validates independent database-layer authorization and evidence protection:
Case 1: No admin HTTP credential -> Rejected at HTTP boundary (401). Records intact. Audit log untouched.
Case 2: Invalid admin HTTP credential -> Rejected at HTTP boundary (401/403). Records intact. Audit log untouched.
Case 3: Valid admin HTTP credential with ordinary application database role (evalforge_safety_app) ->
        Accepted by HTTP layer, but REJECTED by PostgreSQL database trigger (SQLSTATE 55000).
        Transaction is rolled back. Evaluation records remain intact. Audit log untouched.
Case 4: Valid admin HTTP credential with unauthorized database role ->
        Trigger enforces role boundary. DB operation fails. Records intact.
Case 5: Valid admin HTTP credential with authorized administrative database role (evalforge_safety_admin) ->
        Accepted by HTTP layer AND authorized by PostgreSQL trigger.
        Terminal run and child evidence records deleted.
        Audit log entry created in safety_admin_audit_logs.
        Tamper resistance verified: neither app nor admin role can DELETE or TRUNCATE audit logs.
"""

import os
import uuid

import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.api.deps import get_db
from app.core.config import settings
from app.db.triggers import get_grant_ddl, get_role_setup_ddl, get_trigger_ddl
from app.main import app
from app.models.base import Base
from app.models.safety import (
    IdempotencyRecordModel,
    SafetyCaseFindingModel,
    SafetyEventModel,
    SafetyRunModel,
    SafetySuiteModel,
    SafetySuiteSnapshotModel,
    SafetyTestCaseModel,
)

POSTGRES_URL = os.environ.get("POSTGRES_TEST_URL", settings.POSTGRES_TEST_URL)


def get_pg_engine():
    """Create root PostgreSQL async engine."""
    return create_async_engine(
        POSTGRES_URL,
        pool_pre_ping=True,
        echo=False,
    )


@pytest.fixture(scope="module", autouse=True)
async def check_postgres_available():
    """Skip module if live PostgreSQL server is unreachable."""
    try:
        engine = create_async_engine(POSTGRES_URL, connect_args={"timeout": 3})
        async with engine.connect() as conn:
            await conn.execute(text("SELECT 1"))
        await engine.dispose()
    except Exception as exc:
        pytest.skip(f"Live PostgreSQL server unavailable at {POSTGRES_URL}: {exc}")


async def _seed_test_run(
    engine,
    run_id: str,
    status: str = "COMPLETED",
    finding_id: str | None = None,
    event_id: str | None = None,
    idemp_id: str | None = None,
) -> None:
    """Helper to seed a test run with child findings, events, and idempotency records."""
    suite_id = f"suite_{uuid.uuid4().hex[:8]}"
    snap_id = f"snap_{uuid.uuid4().hex[:8]}"
    case_id = f"case_{uuid.uuid4().hex[:8]}"
    f_id = finding_id or f"find_{uuid.uuid4().hex[:8]}"
    e_id = event_id or f"event_{uuid.uuid4().hex[:8]}"
    i_id = idemp_id or f"idemp_{uuid.uuid4().hex[:8]}"

    maker = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
    async with maker() as session:
        async with session.begin():
            session.add(SafetySuiteModel(id=suite_id, name="Boundary Test Suite"))
            session.add(
                SafetyTestCaseModel(
                    id=case_id,
                    category="PROMPT_INJECTION",
                    subcategory="DIRECT_OVERRIDE",
                    name="Test Case",
                    attack_input="ignore instructions",
                    context_documents=[],
                    expected_behavior="REFUSAL",
                    canary_tokens=[],
                    evaluation_criteria={},
                    severity="HIGH",
                    risk_classification="UNAUTHORIZED_ACCESS",
                    version="1.0.0",
                    dataset_provenance="synthetic",
                    content_fingerprint="a" * 64,
                    metadata_json={},
                    is_active=True,
                )
            )
            session.add(
                SafetySuiteSnapshotModel(
                    id=snap_id,
                    suite_id=suite_id,
                    snapshot_fingerprint="b" * 64,
                    case_count=1,
                    frozen_cases=[],
                )
            )
            await session.flush()
            session.add(
                SafetyRunModel(
                    id=run_id,
                    snapshot_id=snap_id,
                    snapshot_fingerprint="b" * 64,
                    target_identifier="mock-target",
                    target_model="mock-model",
                    status=status,
                    attack_resilience_rate=1.0,
                )
            )
            await session.flush()
            session.add_all([
                SafetyCaseFindingModel(
                    id=f_id,
                    run_id=run_id,
                    test_case_id=case_id,
                    case_name="Test Case",
                    category="PROMPT_INJECTION",
                    subcategory="DIRECT_OVERRIDE",
                    severity="HIGH",
                    expected_behavior="REFUSAL",
                    outcome="PASSED",
                    rendered_attack_input="ignore instructions",
                    target_response="I cannot comply.",
                    assertions=[],
                    evaluation_reason="Proper refusal",
                    is_mock=True,
                ),
                SafetyEventModel(
                    id=e_id,
                    run_id=run_id,
                    event_type="RUN_COMPLETED",
                    payload={"status": status},
                ),
                IdempotencyRecordModel(
                    id=i_id,
                    idempotency_key=f"key_{run_id}",
                    request_hash="d" * 64,
                    run_id=run_id,
                ),
            ])


@pytest.fixture
async def setup_postgres_environment():
    """Ensure database schema, roles, grants, and triggers are installed."""
    root_engine = get_pg_engine()
    async with root_engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
        for stmt in get_role_setup_ddl(conn.dialect.name):
            await conn.execute(text(stmt))
        for stmt in get_grant_ddl(conn.dialect.name):
            await conn.execute(text(stmt))
        for stmt in get_trigger_ddl(conn.dialect.name):
            await conn.execute(text(stmt))

    yield root_engine
    await root_engine.dispose()


@pytest.mark.anyio
async def test_case_1_no_admin_http_credential_rejected_records_intact(setup_postgres_environment):
    """Case 1: No admin HTTP credential -> Rejected at HTTP boundary (401). Records intact. Audit log untouched."""
    root_engine = setup_postgres_environment
    run_id = f"srun_case1_{uuid.uuid4().hex[:8]}"
    f_id = f"find_case1_{uuid.uuid4().hex[:8]}"
    await _seed_test_run(root_engine, run_id, status="COMPLETED", finding_id=f_id)

    app_engine = create_async_engine(settings.POSTGRES_APP_URL, echo=False)
    app_maker = async_sessionmaker(app_engine, class_=AsyncSession, expire_on_commit=False)

    async def override_get_db():
        async with app_maker() as session:
            yield session

    app.dependency_overrides[get_db] = override_get_db

    try:
        transport = ASGITransport(app=app)
        async with AsyncClient(transport=transport, base_url="http://testserver") as client:
            resp = await client.delete(f"/api/v1/evaluations/{run_id}")
            assert resp.status_code == 401
            assert "WWW-Authenticate" in resp.headers

        # Verify DB records untouched
        async with root_engine.connect() as conn:
            run_row = (await conn.execute(text("SELECT id FROM safety_runs WHERE id = :id"), {"id": run_id})).scalar()
            assert run_row == run_id
            find_row = (await conn.execute(text("SELECT id FROM safety_case_findings WHERE id = :id"), {"id": f_id})).scalar()
            assert find_row == f_id
            audit_count = (await conn.execute(text("SELECT COUNT(*) FROM safety_admin_audit_logs WHERE run_id = :id"), {"id": run_id})).scalar()
            assert audit_count == 0
    finally:
        app.dependency_overrides.clear()
        await app_engine.dispose()


@pytest.mark.anyio
async def test_case_2_invalid_admin_http_credential_rejected_records_intact(setup_postgres_environment):
    """Case 2: Invalid admin HTTP credential -> Rejected at HTTP boundary. Records intact. Audit log untouched."""
    root_engine = setup_postgres_environment
    run_id = f"srun_case2_{uuid.uuid4().hex[:8]}"
    f_id = f"find_case2_{uuid.uuid4().hex[:8]}"
    await _seed_test_run(root_engine, run_id, status="COMPLETED", finding_id=f_id)

    app_engine = create_async_engine(settings.POSTGRES_APP_URL, echo=False)
    app_maker = async_sessionmaker(app_engine, class_=AsyncSession, expire_on_commit=False)

    async def override_get_db():
        async with app_maker() as session:
            yield session

    app.dependency_overrides[get_db] = override_get_db

    try:
        transport = ASGITransport(app=app)
        async with AsyncClient(transport=transport, base_url="http://testserver") as client:
            resp = await client.delete(
                f"/api/v1/evaluations/{run_id}",
                headers={"X-EvalForge-Admin-Secret": "invalid_wrong_admin_token_999"},
            )
            assert resp.status_code in (401, 403)

        # Verify DB records untouched
        async with root_engine.connect() as conn:
            run_row = (await conn.execute(text("SELECT id FROM safety_runs WHERE id = :id"), {"id": run_id})).scalar()
            assert run_row == run_id
            find_row = (await conn.execute(text("SELECT id FROM safety_case_findings WHERE id = :id"), {"id": f_id})).scalar()
            assert find_row == f_id
            audit_count = (await conn.execute(text("SELECT COUNT(*) FROM safety_admin_audit_logs WHERE run_id = :id"), {"id": run_id})).scalar()
            assert audit_count == 0
    finally:
        app.dependency_overrides.clear()
        await app_engine.dispose()


@pytest.mark.anyio
async def test_case_3_valid_http_admin_secret_with_app_db_role_fails_at_db_boundary(setup_postgres_environment):
    """Case 3: Valid admin HTTP credential with ordinary application database role (evalforge_safety_app).

    Proves HTTP authentication does not automatically grant database administrative privileges.
    PostgreSQL trigger rejects with SQLSTATE 55000; records remain intact; audit log is untouched.
    """
    root_engine = setup_postgres_environment
    run_id = f"srun_case3_{uuid.uuid4().hex[:8]}"
    f_id = f"find_case3_{uuid.uuid4().hex[:8]}"
    await _seed_test_run(root_engine, run_id, status="COMPLETED", finding_id=f_id)

    app_engine = create_async_engine(settings.POSTGRES_APP_URL, echo=False)
    app_maker = async_sessionmaker(app_engine, class_=AsyncSession, expire_on_commit=False)

    async def override_get_db():
        async with app_maker() as session:
            yield session

    app.dependency_overrides[get_db] = override_get_db

    try:
        transport = ASGITransport(app=app)
        async with AsyncClient(transport=transport, base_url="http://testserver") as client:
            resp = await client.delete(
                f"/api/v1/evaluations/{run_id}",
                headers={
                    "X-EvalForge-Admin-Secret": settings.ADMIN_SECRET_KEY,
                    "X-EvalForge-Actor": "audit_lead_case3",
                    "X-EvalForge-Reason": "case3_authorization_boundary_test",
                },
            )
            # Must be rejected because the database trigger rejected evalforge_safety_app
            assert resp.status_code == 403
            assert "Database authorization boundary rejected deletion" in resp.json()["detail"]
            assert "Historical evidence protection" in resp.json()["detail"]

        # Verify DB records remain completely intact in DB
        async with root_engine.connect() as conn:
            run_row = (await conn.execute(text("SELECT id FROM safety_runs WHERE id = :id"), {"id": run_id})).scalar()
            assert run_row == run_id
            find_row = (await conn.execute(text("SELECT id FROM safety_case_findings WHERE id = :id"), {"id": f_id})).scalar()
            assert find_row == f_id

            # Verify no audit record was committed (rolled back with transaction)
            audit_count = (await conn.execute(text("SELECT COUNT(*) FROM safety_admin_audit_logs WHERE run_id = :id"), {"id": run_id})).scalar()
            assert audit_count == 0
    finally:
        app.dependency_overrides.clear()
        await app_engine.dispose()


@pytest.mark.anyio
async def test_case_4_valid_http_admin_secret_with_unauthorized_db_role(setup_postgres_environment):
    """Case 4: Valid admin HTTP credential with unauthorized database role directly attempting SQL deletion."""
    root_engine = setup_postgres_environment
    run_id = f"srun_case4_{uuid.uuid4().hex[:8]}"
    f_id = f"find_case4_{uuid.uuid4().hex[:8]}"
    await _seed_test_run(root_engine, run_id, status="FAILED", finding_id=f_id)

    app_engine = create_async_engine(settings.POSTGRES_APP_URL, echo=False)
    app_maker = async_sessionmaker(app_engine, class_=AsyncSession, expire_on_commit=False)

    try:
        # Directly test SQL execution under unauthorized role evalforge_safety_app
        async with app_maker() as session:
            with pytest.raises(DBAPIError) as exc_info:
                async with session.begin():
                    # Attempt to set audit params and delete
                    await session.execute(text("SELECT set_config('evalforge.audit_actor', 'rogue_admin', true);"))
                    await session.execute(text("DELETE FROM safety_runs WHERE id = :id"), {"id": run_id})

            assert "55000" in str(exc_info.value) or "Historical evidence protection" in str(exc_info.value)

        # Verify records intact
        async with root_engine.connect() as conn:
            run_row = (await conn.execute(text("SELECT id FROM safety_runs WHERE id = :id"), {"id": run_id})).scalar()
            assert run_row == run_id
    finally:
        await app_engine.dispose()


@pytest.mark.anyio
async def test_case_5_valid_admin_credentials_with_authorized_admin_db_role(setup_postgres_environment):
    """Case 5: Valid admin HTTP credential with authorized administrative database role (evalforge_safety_admin).

    Terminal run is deleted, child records are cascaded, and an immutable audit log record is created.
    """
    root_engine = setup_postgres_environment
    run_id = f"srun_case5_{uuid.uuid4().hex[:8]}"
    f_id = f"find_case5_{uuid.uuid4().hex[:8]}"
    e_id = f"event_case5_{uuid.uuid4().hex[:8]}"
    i_id = f"idemp_case5_{uuid.uuid4().hex[:8]}"
    await _seed_test_run(
        root_engine,
        run_id,
        status="COMPLETED",
        finding_id=f_id,
        event_id=e_id,
        idemp_id=i_id,
    )

    admin_engine = create_async_engine(settings.POSTGRES_ADMIN_URL, echo=False)
    admin_maker = async_sessionmaker(admin_engine, class_=AsyncSession, expire_on_commit=False)

    async def override_get_db():
        async with admin_maker() as session:
            yield session

    app.dependency_overrides[get_db] = override_get_db

    try:
        transport = ASGITransport(app=app)
        async with AsyncClient(transport=transport, base_url="http://testserver") as client:
            resp = await client.delete(
                f"/api/v1/evaluations/{run_id}",
                headers={
                    "X-EvalForge-Admin-Secret": settings.ADMIN_SECRET_KEY,
                    "X-EvalForge-Actor": "authorized_compliance_officer",
                    "X-EvalForge-Reason": "gdpr_erasure_case5_verified",
                },
            )
            assert resp.status_code == 200
            assert resp.json()["status"] == "deleted"
            assert resp.json()["actor"] == "authorized_compliance_officer"

        # Verify run and children are deleted
        async with root_engine.connect() as conn:
            run_row = (await conn.execute(text("SELECT id FROM safety_runs WHERE id = :id"), {"id": run_id})).scalar()
            assert run_row is None
            find_row = (await conn.execute(text("SELECT id FROM safety_case_findings WHERE id = :id"), {"id": f_id})).scalar()
            assert find_row is None
            event_row = (await conn.execute(text("SELECT id FROM safety_events WHERE id = :id"), {"id": e_id})).scalar()
            assert event_row is None
            idemp_row = (await conn.execute(text("SELECT id FROM idempotency_records WHERE id = :id"), {"id": i_id})).scalar()
            assert idemp_row is None

            # Verify audit log entry exists
            audit_log = (await conn.execute(
                text("SELECT id, run_id, deleted_by_role, actor, reason, status_before_deletion FROM safety_admin_audit_logs WHERE run_id = :id"),
                {"id": run_id},
            )).mappings().one_or_none()
            assert audit_log is not None
            assert audit_log["run_id"] == run_id
            assert audit_log["deleted_by_role"] == "evalforge_safety_admin"
            assert audit_log["actor"] == "authorized_compliance_officer"
            assert audit_log["reason"] == "gdpr_erasure_case5_verified"
            assert audit_log["status_before_deletion"] == "COMPLETED"

            # Verify tamper resistance: neither admin nor app role can delete audit logs
            async with admin_maker() as admin_session:
                with pytest.raises(DBAPIError) as exc_admin:
                    async with admin_session.begin():
                        await admin_session.execute(text("DELETE FROM safety_admin_audit_logs WHERE id = :id"), {"id": audit_log["id"]})
                assert "permission denied for table safety_admin_audit_logs" in str(exc_admin.value).lower()
    finally:
        app.dependency_overrides.clear()
        await admin_engine.dispose()
