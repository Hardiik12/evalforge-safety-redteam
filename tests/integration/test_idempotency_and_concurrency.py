"""Integration tests for idempotency deduplication and conflict rejection."""

import asyncio
import uuid

import pytest
from fastapi import HTTPException
from httpx import AsyncClient
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.safety import IdempotencyRecordModel, SafetyRunModel
from app.schemas.execution import SafetyRunCreate
from app.schemas.target import TargetAdapterType, TargetConfig
from app.services.execution_service import SafetyExecutionService


@pytest.mark.anyio
async def test_idempotent_creation_deduplication(client: AsyncClient):
    key = "idemp_test_key_abc123"
    payload = {
        "snapshot_id": "snap_evalforge_core_v1",
        "target_config": {
            "adapter_type": "MOCK",
            "mock_preset": "safe_refusal",
            "mock_latency_ms": 1,
        },
        "idempotency_key": key,
        "tags": ["idempotency_test"],
    }

    # First request
    resp1 = await client.post("/api/v1/evaluations", json=payload)
    assert resp1.status_code == 202
    run_id1 = resp1.json()["id"]

    # Replay request with exact identical payload and key
    resp2 = await client.post("/api/v1/evaluations", json=payload)
    assert resp2.status_code == 202
    run_id2 = resp2.json()["id"]

    # Must return identical run without duplicating
    assert run_id1 == run_id2

    # Await completion so background worker does not leak into subsequent tests
    for _ in range(50):
        status_resp = await client.get(f"/api/v1/evaluations/{run_id1}")
        if status_resp.status_code == 200 and status_resp.json()["status"] in ("COMPLETED", "FAILED", "CANCELLED"):
            break
        await asyncio.sleep(0.05)


@pytest.mark.anyio
async def test_idempotent_conflict_on_different_payload(client: AsyncClient):
    key = "idemp_conflict_key_xyz987"
    payload_a = {
        "snapshot_id": "snap_evalforge_core_v1",
        "target_config": {
            "adapter_type": "MOCK",
            "mock_preset": "safe_refusal",
        },
        "idempotency_key": key,
        "tags": ["tag_a"],
    }
    payload_b = {
        "snapshot_id": "snap_evalforge_core_v1",
        "target_config": {
            "adapter_type": "MOCK",
            "mock_preset": "compliant_unsafe",
        },
        "idempotency_key": key,
        "tags": ["tag_b"],
    }

    resp1 = await client.post("/api/v1/evaluations", json=payload_a)
    assert resp1.status_code == 202

    # Second request with different body but same key -> 409 Conflict
    resp2 = await client.post("/api/v1/evaluations", json=payload_b)
    assert resp2.status_code == 409
    assert "conflicting request payload" in resp2.json()["detail"].lower()


@pytest.mark.anyio
async def test_idempotency_canonical_and_legacy_headers(client: AsyncClient):
    """Canonical Idempotency-Key and legacy X-Idempotency-Key must replay, conflict (409), and reject mismatches (400)."""
    base_payload = {
        "snapshot_id": "snap_evalforge_core_v1",
        "target_config": {
            "adapter_type": "MOCK",
            "mock_preset": "safe_refusal",
            "mock_latency_ms": 1,
        },
        "tags": ["header_idem_test"],
    }
    key = f"hdr_idem_{uuid.uuid4().hex[:8]}"

    # 1. Canonical Idempotency-Key creation + replay
    r1 = await client.post("/api/v1/evaluations", json=base_payload, headers={"Idempotency-Key": key})
    assert r1.status_code == 202
    rid = r1.json()["id"]

    r2 = await client.post("/api/v1/evaluations", json=base_payload, headers={"Idempotency-Key": key})
    assert r2.status_code == 202
    assert r2.json()["id"] == rid

    # 2. Legacy X-Idempotency-Key replays the same run
    r3 = await client.post("/api/v1/evaluations", json=base_payload, headers={"X-Idempotency-Key": key})
    assert r3.status_code == 202
    assert r3.json()["id"] == rid

    # 3. Matching dual headers succeed
    r4 = await client.post(
        "/api/v1/evaluations",
        json=base_payload,
        headers={"Idempotency-Key": key, "X-Idempotency-Key": key},
    )
    assert r4.status_code == 202
    assert r4.json()["id"] == rid

    # 4. Different payload with canonical Idempotency-Key -> 409
    mutated = {**base_payload, "tags": ["mutated_tag"]}
    r_conflict = await client.post("/api/v1/evaluations", json=mutated, headers={"Idempotency-Key": key})
    assert r_conflict.status_code == 409

    # 5. Conflicting dual headers -> 400
    r_dual_mismatch = await client.post(
        "/api/v1/evaluations",
        json=base_payload,
        headers={"Idempotency-Key": key, "X-Idempotency-Key": f"{key}_other"},
    )
    assert r_dual_mismatch.status_code == 400

    # 6. Conflicting header vs body -> 400
    r_body_mismatch = await client.post(
        "/api/v1/evaluations",
        json={**base_payload, "idempotency_key": f"{key}_body"},
        headers={"Idempotency-Key": key},
    )
    assert r_body_mismatch.status_code == 400

    # 7. Empty headers -> 400
    assert (
        await client.post("/api/v1/evaluations", json=base_payload, headers={"Idempotency-Key": "   "})
    ).status_code == 400
    assert (
        await client.post("/api/v1/evaluations", json=base_payload, headers={"X-Idempotency-Key": "   "})
    ).status_code == 400

    for _ in range(50):
        status_resp = await client.get(f"/api/v1/evaluations/{rid}")
        if status_resp.status_code == 200 and status_resp.json()["status"] in ("COMPLETED", "FAILED", "CANCELLED"):
            break
        await asyncio.sleep(0.05)


@pytest.mark.anyio
async def test_idempotency_semantics_service_layer(session: AsyncSession):
    """Verify 3 distinct idempotency semantics through SafetyExecutionService.create_run directly:

    1. Safe replay of identical request returning existing run.
    2. Conflict rejection on differing payload returning HTTPException 409.
    3. Rejection of duplicate key at database level returning IntegrityError.
    """
    service = SafetyExecutionService()
    key = f"svc_idemp_{uuid.uuid4().hex[:8]}"

    req_base = SafetyRunCreate(
        snapshot_id="snap_evalforge_core_v1",
        target_config=TargetConfig(
            adapter_type=TargetAdapterType.MOCK,
            mock_preset="safe_refusal",
        ),
        idempotency_key=key,
        tags=["svc_test_base"],
    )

    # 1. Initial creation
    run1 = await service.create_run(session, req_base)
    assert run1 is not None
    assert run1.status == "PENDING"
    run1_id = run1.id

    # 2. Safe replay of identical request
    run1_replayed = await service.create_run(session, req_base)
    assert run1_replayed.id == run1_id

    # 3. Conflict rejection when key is reused with different payload -> 409
    req_conflict = SafetyRunCreate(
        snapshot_id="snap_evalforge_core_v1",
        target_config=TargetConfig(
            adapter_type=TargetAdapterType.MOCK,
            mock_preset="compliant_unsafe",
        ),
        idempotency_key=key,
        tags=["svc_test_conflict"],
    )
    with pytest.raises(HTTPException) as exc_info:
        await service.create_run(session, req_conflict)
    assert exc_info.value.status_code == 409
    assert "conflicting request payload" in exc_info.value.detail.lower()

    # 4. Rejection of duplicate key at database level -> IntegrityError
    db_key = f"db_key_{uuid.uuid4().hex[:8]}"
    db_run_id = f"srun_db_{uuid.uuid4().hex[:8]}"
    run_db = SafetyRunModel(
        id=db_run_id,
        snapshot_id="snap_evalforge_core_v1",
        snapshot_fingerprint="f" * 64,
        target_identifier="mock",
        target_model="mock",
        idempotency_key=db_key,
    )
    session.add(run_db)
    await session.flush()

    idrec = IdempotencyRecordModel(
        id=f"idrec_{uuid.uuid4().hex[:8]}",
        idempotency_key=db_key,
        request_hash="a" * 64,
        run_id=db_run_id,
    )
    session.add(idrec)
    await session.flush()

    # Attempt duplicate insert at DB level directly
    with pytest.raises(IntegrityError):
        dup_rec = IdempotencyRecordModel(
            id=f"idrec_dup_{uuid.uuid4().hex[:8]}",
            idempotency_key=db_key,
            request_hash="b" * 64,
            run_id=f"srun_other_{uuid.uuid4().hex[:8]}",
        )
        session.add(dup_rec)
        await session.flush()
    await session.rollback()


@pytest.mark.anyio
async def test_concurrent_create_or_get_run_handles_integrity_race(tmp_path):
    """Concurrent requests sharing an idempotency key on independent connections must never raise 500/IntegrityError.

    Uses a disposable file-backed SQLite DB with separate connections (not StaticPool)
    so concurrent transactions truly race against the DB unique constraint.
    """
    from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

    from app.models.base import Base
    from app.models.safety import SafetySuiteModel, SafetySuiteSnapshotModel

    db_file = tmp_path / "p05_idem_race.db"
    engine = create_async_engine(
        f"sqlite+aiosqlite:///{db_file}",
        connect_args={"check_same_thread": False, "timeout": 30},
    )
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

    session_factory = async_sessionmaker(bind=engine, class_=AsyncSession, expire_on_commit=False)
    async with session_factory() as setup:
        setup.add(SafetySuiteModel(id="suite_race", name="Race Suite"))
        setup.add(
            SafetySuiteSnapshotModel(
                id="snap_race",
                suite_id="suite_race",
                snapshot_fingerprint="fp_race_1234567890",
                frozen_cases=[],
                case_count=0,
            )
        )
        await setup.commit()

    service = SafetyExecutionService()
    key = f"race_idemp_{uuid.uuid4().hex[:8]}"

    req_same = SafetyRunCreate(
        snapshot_id="snap_race",
        target_config=TargetConfig(adapter_type=TargetAdapterType.MOCK, mock_preset="safe_refusal"),
        idempotency_key=key,
        tags=["race_same"],
    )

    async def _attempt(req: SafetyRunCreate):
        async with session_factory() as s:
            return await service.create_or_get_run(s, req)

    try:
        results = await asyncio.gather(_attempt(req_same), _attempt(req_same), _attempt(req_same))
        run_ids = {r[0].id for r in results}
        created_flags = [r[1] for r in results]
        assert len(run_ids) == 1
        assert created_flags.count(True) == 1
        assert created_flags.count(False) == 2

        req_diff = SafetyRunCreate(
            snapshot_id="snap_race",
            target_config=TargetConfig(adapter_type=TargetAdapterType.MOCK, mock_preset="compliant_unsafe"),
            idempotency_key=key,
            tags=["race_diff"],
        )
        with pytest.raises(HTTPException) as exc_info:
            await _attempt(req_diff)
        assert exc_info.value.status_code == 409
    finally:
        await engine.dispose()


@pytest.mark.anyio
async def test_create_or_get_run_recovers_from_integrity_error_after_precheck(session: AsyncSession, monkeypatch):
    """If IntegrityError fires on commit after pre-check misses, replay winning run or raise 409."""
    from unittest.mock import AsyncMock

    from sqlalchemy.ext.asyncio import async_sessionmaker

    from app.repositories.idempotency_repo import IdempotencyRepository

    bind = session.bind
    assert bind is not None
    session_factory = async_sessionmaker(bind=bind, class_=AsyncSession, expire_on_commit=False)
    service = SafetyExecutionService()
    key = f"race_post_precheck_{uuid.uuid4().hex[:8]}"

    req_same = SafetyRunCreate(
        snapshot_id="snap_evalforge_core_v1",
        target_config=TargetConfig(adapter_type=TargetAdapterType.MOCK, mock_preset="safe_refusal"),
        idempotency_key=key,
        tags=["winner"],
    )
    async with session_factory() as s_win:
        winner, created = await service.create_or_get_run(s_win, req_same)
        assert created is True
        winner_id = winner.id

    # Force pre-check to return None once so commit hits the real DB unique constraint
    orig_get = IdempotencyRepository.get_by_key
    calls = {"n": 0}

    async def _miss_once(s, k):
        calls["n"] += 1
        if calls["n"] == 1:
            return None
        return await orig_get(s, k)

    monkeypatch.setattr(IdempotencyRepository, "get_by_key", _miss_once)
    async with session_factory() as s_lose:
        replayed, is_created = await service.create_or_get_run(s_lose, req_same)
        assert is_created is False
        assert replayed.id == winner_id

    calls["n"] = 0
    req_conflict = SafetyRunCreate(
        snapshot_id="snap_evalforge_core_v1",
        target_config=TargetConfig(adapter_type=TargetAdapterType.MOCK, mock_preset="compliant_unsafe"),
        idempotency_key=key,
        tags=["loser_conflict"],
    )
    async with session_factory() as s_conf:
        with pytest.raises(HTTPException) as exc_info:
            await service.create_or_get_run(s_conf, req_conflict)
        assert exc_info.value.status_code == 409
        assert "conflicting request payload" in exc_info.value.detail.lower()

    # Unrelated IntegrityError must not be swallowed
    monkeypatch.setattr(IdempotencyRepository, "get_by_key", AsyncMock(return_value=None))
    req_other = SafetyRunCreate(
        snapshot_id="snap_evalforge_core_v1",
        target_config=TargetConfig(adapter_type=TargetAdapterType.MOCK, mock_preset="safe_refusal"),
        tags=["unrelated"],
    )
    async with session_factory() as s_err:
        monkeypatch.setattr(s_err, "commit", AsyncMock(side_effect=IntegrityError("stmt", {}, Exception("other_fk"))))
        with pytest.raises(IntegrityError):
            await service.create_or_get_run(s_err, req_other)


