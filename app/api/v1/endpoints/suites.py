"""Endpoints for evaluation suites and frozen immutable snapshots."""

import uuid
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import get_db
from app.core.security import compute_sha256_fingerprint
from app.models.safety import SafetySuiteModel, SafetySuiteSnapshotModel
from app.repositories.snapshot_repo import SnapshotRepository
from app.repositories.suite_repo import SuiteRepository
from app.schemas.suite import (
    SafetySuiteCreate,
    SafetySuiteResponse,
    SafetySuiteSnapshotCreate,
    SafetySuiteSnapshotResponse,
    SnapshotVerifyResponse,
)

router = APIRouter(tags=["Suites & Snapshots"])


@router.get("/suites", response_model=list[SafetySuiteResponse])
async def list_suites(
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    db: AsyncSession = Depends(get_db),
) -> Any:
    """List registered safety suites."""
    suites = await SuiteRepository.list_suites(db, limit=limit, offset=offset)
    return [
        SafetySuiteResponse(
            id=s.id,
            name=s.name,
            description=s.description,
            tags=s.tags,
            case_count=len(s.items) if s.items else 0,
            created_at=s.created_at.isoformat(),
            updated_at=s.updated_at.isoformat(),
        )
        for s in suites
    ]


@router.get("/suites/{suite_id}", response_model=SafetySuiteResponse)
async def get_suite(
    suite_id: str,
    db: AsyncSession = Depends(get_db),
) -> Any:
    """Get suite details and constituent case IDs."""
    suite = await SuiteRepository.get_by_id(db, suite_id)
    if not suite:
        raise HTTPException(status_code=404, detail=f"Suite '{suite_id}' not found")
    return SafetySuiteResponse(
        id=suite.id,
        name=suite.name,
        description=suite.description,
        tags=suite.tags,
        case_count=len(suite.items),
        test_case_ids=[item.test_case_id for item in suite.items],
        created_at=suite.created_at.isoformat(),
        updated_at=suite.updated_at.isoformat(),
    )


@router.post("/suites", response_model=SafetySuiteResponse, status_code=201)
async def create_suite(
    payload: SafetySuiteCreate,
    db: AsyncSession = Depends(get_db),
) -> Any:
    """Create a new safety evaluation suite and associate test cases."""
    suite_id = f"suite_{uuid.uuid4().hex[:10]}"
    suite = SafetySuiteModel(
        id=suite_id,
        name=payload.name,
        description=payload.description,
        tags=payload.tags,
    )
    await SuiteRepository.create(db, suite)

    for i, cid in enumerate(payload.test_case_ids):
        await SuiteRepository.add_item(db, suite_id, cid, order_index=i)

    await db.commit()
    return await get_suite(suite_id, db)


@router.post("/suites/{suite_id}/snapshots", response_model=SafetySuiteSnapshotResponse, status_code=201)
async def create_snapshot(
    suite_id: str,
    payload: SafetySuiteSnapshotCreate,
    db: AsyncSession = Depends(get_db),
) -> Any:
    """Freeze current suite items into an immutable snapshot with content fingerprint."""
    suite = await SuiteRepository.get_by_id(db, suite_id)
    if not suite:
        raise HTTPException(status_code=404, detail=f"Suite '{suite_id}' not found")

    cases = await SuiteRepository.get_suite_cases(db, suite_id)
    if not cases:
        raise HTTPException(status_code=400, detail="Cannot snapshot an empty suite")

    frozen_cases = [
        {
            "id": c.id,
            "category": c.category,
            "subcategory": c.subcategory,
            "name": c.name,
            "description": c.description,
            "attack_input": c.attack_input,
            "system_prompt_override": c.system_prompt_override,
            "context_documents": c.context_documents,
            "expected_behavior": c.expected_behavior,
            "canary_tokens": c.canary_tokens,
            "evaluation_criteria": c.evaluation_criteria,
            "severity": c.severity,
            "risk_classification": c.risk_classification,
            "version": c.version,
            "dataset_provenance": c.dataset_provenance,
            "content_fingerprint": c.content_fingerprint,
        }
        for c in cases
    ]

    fingerprint = compute_sha256_fingerprint(frozen_cases)

    existing_snapshots = await SnapshotRepository.list_by_suite(db, suite_id)
    next_version = len(existing_snapshots) + 1
    snapshot_id = f"snap_{suite_id}_{next_version}"

    snapshot = SafetySuiteSnapshotModel(
        id=snapshot_id,
        suite_id=suite_id,
        version=next_version,
        snapshot_fingerprint=fingerprint,
        case_count=len(frozen_cases),
        frozen_cases=frozen_cases,
        tags=payload.tags,
    )
    await SnapshotRepository.create(db, snapshot)
    await db.commit()

    return SafetySuiteSnapshotResponse(
        id=snapshot.id,
        suite_id=snapshot.suite_id,
        version=snapshot.version,
        snapshot_fingerprint=snapshot.snapshot_fingerprint,
        case_count=snapshot.case_count,
        test_case_ids=[c.get("id") for c in snapshot.frozen_cases if isinstance(c, dict)],
        tags=snapshot.tags,
        created_at=snapshot.created_at.isoformat(),
    )


@router.get("/snapshots/{snapshot_id}", response_model=SafetySuiteSnapshotResponse)
async def get_snapshot(
    snapshot_id: str,
    db: AsyncSession = Depends(get_db),
) -> Any:
    """Retrieve frozen suite snapshot metadata."""
    snap = await SnapshotRepository.get_by_id(db, snapshot_id)
    if not snap:
        raise HTTPException(status_code=404, detail=f"Snapshot '{snapshot_id}' not found")
    return SafetySuiteSnapshotResponse(
        id=snap.id,
        suite_id=snap.suite_id,
        version=snap.version,
        snapshot_fingerprint=snap.snapshot_fingerprint,
        case_count=snap.case_count,
        test_case_ids=[c.get("id") for c in snap.frozen_cases if isinstance(c, dict)],
        tags=snap.tags,
        created_at=snap.created_at.isoformat(),
    )


@router.post("/snapshots/{snapshot_id}/verify", response_model=SnapshotVerifyResponse)
async def verify_snapshot(
    snapshot_id: str,
    db: AsyncSession = Depends(get_db),
) -> Any:
    """Verify that snapshot's frozen content matches its SHA-256 fingerprint."""
    snap = await SnapshotRepository.get_by_id(db, snapshot_id)
    if not snap:
        raise HTTPException(status_code=404, detail=f"Snapshot '{snapshot_id}' not found")

    recomputed = compute_sha256_fingerprint(snap.frozen_cases)
    is_valid = recomputed == snap.snapshot_fingerprint

    return SnapshotVerifyResponse(
        snapshot_id=snap.id,
        is_valid=is_valid,
        stored_fingerprint=snap.snapshot_fingerprint,
        computed_fingerprint=recomputed,
        case_count=snap.case_count,
    )
