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


