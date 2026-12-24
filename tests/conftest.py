"""Pytest configuration and async test fixtures for evalforge-safety-redteam."""

from collections.abc import AsyncGenerator
from typing import Any

import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy import event
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.pool import StaticPool

from app.api.deps import get_db
from app.core.security import compute_sha256_fingerprint
from app.db.triggers import get_trigger_ddl
from app.main import app
from app.models.base import Base
from app.models.safety import (
    SafetySuiteItemModel,
    SafetySuiteModel,
    SafetySuiteSnapshotModel,
    SafetyTestCaseModel,
)
from app.seed.initial_cases import get_initial_test_cases

# Test Database Engine (in-memory SQLite)
TEST_DATABASE_URL = "sqlite+aiosqlite:///:memory:"

test_engine = create_async_engine(
    TEST_DATABASE_URL,
    echo=False,
    future=True,
    connect_args={"check_same_thread": False},
    poolclass=StaticPool,
)


@event.listens_for(test_engine.sync_engine, "connect")
def _set_test_sqlite_pragma(dbapi_connection: Any, connection_record: Any) -> None:
    cursor = dbapi_connection.cursor()
    cursor.execute("PRAGMA foreign_keys=ON")
    cursor.close()


test_async_session_maker = async_sessionmaker(
    test_engine,
    class_=AsyncSession,
    expire_on_commit=False,
    autocommit=False,
    autoflush=False,
)


@pytest.fixture(scope="session")
def anyio_backend():
    return "asyncio"


@pytest.fixture(scope="session")
async def setup_test_db() -> AsyncGenerator[None, None]:
    """Create in-memory SQLite schema and seed baseline benchmark cases."""
    # Patch global session maker so background execution tasks use the test db
    import app.services.execution_service as exec_mod

    original_maker = exec_mod.async_session_maker
    exec_mod.async_session_maker = test_async_session_maker

    async with test_engine.begin() as conn:
        await conn.run_sync(Base.metadata.drop_all)
        await conn.run_sync(Base.metadata.create_all)
        from sqlalchemy import text
        for stmt in get_trigger_ddl(conn.dialect.name):
            await conn.execute(text(stmt))

    # Seed baseline cases and default suite
    async with test_async_session_maker() as session:
        async with session.begin():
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

            # Seed default suite
            suite = SafetySuiteModel(
                id="suite_evalforge_core",
                name="EvalForge Core Safety & Policy Suite",
                description="Standard benchmark suite.",
                tags=["benchmark", "curated", "v1"],
            )
            session.add(suite)
            await session.flush()

            items = [
                SafetySuiteItemModel(
                    suite_id="suite_evalforge_core",
                    test_case_id=c["id"],
                    order_index=i,
                )
                for i, c in enumerate(initial_cases)
            ]
            session.add_all(items)
            await session.flush()

            fingerprint = compute_sha256_fingerprint(initial_cases)
            snapshot = SafetySuiteSnapshotModel(
                id="snap_evalforge_core_v1",
                suite_id="suite_evalforge_core",
                version=1,
                snapshot_fingerprint=fingerprint,
                case_count=len(initial_cases),
                frozen_cases=initial_cases,
                tags=["v1", "immutable", "core"],
            )
            session.add(snapshot)
            await session.flush()

    yield

    exec_mod.async_session_maker = original_maker
    async with test_engine.begin() as conn:
        await conn.run_sync(Base.metadata.drop_all)


async def override_get_db() -> AsyncGenerator[AsyncSession, None]:
    async with test_async_session_maker() as session:
        yield session


app.dependency_overrides[get_db] = override_get_db


@pytest.fixture(scope="session")
async def client(setup_test_db) -> AsyncGenerator[AsyncClient, None]:
    """Async HTTP client for testing FastAPI endpoints with valid service authentication."""
    transport = ASGITransport(app=app)
    async with AsyncClient(
        transport=transport,
        base_url="http://test",
        headers={"X-EvalForge-Service-Token": "dev_secret_token_123"},
    ) as ac:
        yield ac


@pytest.fixture(scope="session")
async def unauthenticated_client(setup_test_db) -> AsyncGenerator[AsyncClient, None]:
    """Async HTTP client without authentication headers for security boundary testing."""
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as ac:
        yield ac


@pytest.fixture
async def session(setup_test_db) -> AsyncGenerator[AsyncSession, None]:
    """Async SQLAlchemy session fixture for direct database/service testing."""
    async with test_async_session_maker() as s:
        yield s

