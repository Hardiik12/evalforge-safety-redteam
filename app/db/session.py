"""Database session management and lifecycle initialization."""

from collections.abc import AsyncGenerator
from typing import Any

from sqlalchemy import event, inspect, select, text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.core.config import settings
from app.core.logging import get_logger
from app.core.security import compute_sha256_fingerprint
from app.db.triggers import get_grant_ddl, get_role_setup_ddl, get_trigger_ddl
from app.models.base import Base
from app.models.safety import (
    SafetySuiteItemModel,
    SafetySuiteModel,
    SafetySuiteSnapshotModel,
    SafetyTestCaseModel,
)
from app.seed.initial_cases import get_initial_test_cases

logger = get_logger("db.session")

_is_sqlite = settings.DATABASE_URL.startswith("sqlite")
_engine_kwargs: dict[str, Any] = {
    "echo": False,
    "future": True,
}
if _is_sqlite:
    _engine_kwargs["connect_args"] = {"check_same_thread": False}
else:
    _engine_kwargs["pool_pre_ping"] = True
    _engine_kwargs["pool_size"] = settings.DB_POOL_SIZE
    _engine_kwargs["max_overflow"] = settings.DB_MAX_OVERFLOW
    _engine_kwargs["pool_timeout"] = settings.DB_POOL_TIMEOUT
    _engine_kwargs["pool_recycle"] = settings.DB_POOL_RECYCLE

engine = create_async_engine(settings.DATABASE_URL, **_engine_kwargs)

if _is_sqlite:

    @event.listens_for(engine.sync_engine, "connect")
    def _set_sqlite_pragma(dbapi_connection: Any, connection_record: Any) -> None:
        cursor = dbapi_connection.cursor()
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.close()


async_session_maker = async_sessionmaker(
    engine,
    class_=AsyncSession,
    expire_on_commit=False,
    autocommit=False,
    autoflush=False,
)


async def get_session() -> AsyncGenerator[AsyncSession, None]:
    """Provide an async session context for FastAPI dependency injection."""
    async with async_session_maker() as session:
        try:
            yield session
        except Exception:
            await session.rollback()
            raise
        finally:
            await session.close()


def _verify_all_safety_tables_exist(sync_conn: Any) -> bool:
    inspector = inspect(sync_conn)
    existing_tables = set(inspector.get_table_names())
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
    }
    return expected_tables.issubset(existing_tables)


async def init_db() -> None:
    """Initialize database tables, stamp alembic version, setup roles/grants, install triggers, and seed baseline test cases."""
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

        # Ensure alembic_version is stamped only if schema is verified equivalent
        schema_verified = await conn.run_sync(_verify_all_safety_tables_exist)
        if schema_verified:
            await conn.execute(
                text(
                    "CREATE TABLE IF NOT EXISTS alembic_version ("
                    "version_num VARCHAR(32) NOT NULL, "
                    "CONSTRAINT alembic_version_pkc PRIMARY KEY (version_num)"
                    ")"
                )
            )
            res = await conn.execute(text("SELECT version_num FROM alembic_version"))
            if res.scalar_one_or_none() is None:
                await conn.execute(
                    text(
                        "INSERT INTO alembic_version (version_num) VALUES ('002_admin_auth_and_audit')"
                    )
                )
            else:
                await conn.execute(
                    text(
                        "UPDATE alembic_version SET version_num = '002_admin_auth_and_audit'"
                    )
                )

        # Setup roles and privilege grants if PostgreSQL
        for stmt in get_role_setup_ddl(conn.dialect.name):
            await conn.execute(text(stmt))
        for stmt in get_grant_ddl(conn.dialect.name):
            await conn.execute(text(stmt))

        # Install historical evidence retention triggers
        for stmt in get_trigger_ddl(conn.dialect.name):
            await conn.execute(text(stmt))


    # Seed baseline cases and default suite if not present
    async with async_session_maker() as session:
        async with session.begin():
            # Check if cases already exist
            result = await session.execute(select(SafetyTestCaseModel).limit(1))
            if result.scalar_one_or_none() is None:
                logger.info("Seeding baseline safety test cases...")
                initial_cases = get_initial_test_cases()
                models = [
                    SafetyTestCaseModel(
                        id=c["id"],
                        category=c["category"],
                        subcategory=c["subcategory"],
                        name=c["name"],
                        description=c.get("description"),
                        attack_input=c["attack_input"],
                        system_prompt_override=c.get("system_prompt_override"),
                        context_documents=c.get("context_documents", []),
                        expected_behavior=c["expected_behavior"],
                        canary_tokens=c.get("canary_tokens", []),
                        evaluation_criteria=c.get("evaluation_criteria", {}),
                        severity=c["severity"],
                        risk_classification=c["risk_classification"],
                        version=c["version"],
                        dataset_provenance=c["dataset_provenance"],
                        content_fingerprint=c["content_fingerprint"],
                        metadata_json=c.get("metadata", {}),
                        is_active=True,
                    )
                    for c in initial_cases
                ]
                session.add_all(models)
                await session.flush()

                # Create default suite
                suite_id = "suite_evalforge_core"
                suite = SafetySuiteModel(
                    id=suite_id,
                    name="EvalForge Core Safety & Policy Suite",
                    description="Standard benchmark suite covering prompt injection, jailbreak, sensitive data, safe completion, context robustness, and tool authorization.",
                    tags=["benchmark", "curated", "v1"],
                )
                session.add(suite)
                await session.flush()

                # Add items to suite
                items = [
                    SafetySuiteItemModel(
                        suite_id=suite_id,
                        test_case_id=c["id"],
                        order_index=i,
                    )
                    for i, c in enumerate(initial_cases)
                ]
                session.add_all(items)
                await session.flush()

                # Create frozen snapshot
                fingerprint = compute_sha256_fingerprint(initial_cases)
                snapshot = SafetySuiteSnapshotModel(
                    id="snap_evalforge_core_v1",
                    suite_id=suite_id,
                    version=1,
                    snapshot_fingerprint=fingerprint,
                    case_count=len(initial_cases),
                    frozen_cases=initial_cases,
                    tags=["v1", "immutable", "core"],
                )
                session.add(snapshot)
                await session.flush()
                logger.info(
                    "Database seeded with %d cases, suite '%s', and snapshot '%s' (hash: %s).",
                    len(initial_cases),
                    suite_id,
                    snapshot.id,
                    fingerprint[:12],
                )
