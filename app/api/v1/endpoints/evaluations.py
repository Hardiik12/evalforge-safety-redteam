"""Endpoints for evaluation runs, progress tracking, findings, and summaries."""

from typing import Any

from fastapi import APIRouter, Depends, Header, HTTPException, Query
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import get_db, get_execution_service, verify_admin_token
from app.core.auth_context import AdminAuthorizationContext
from app.repositories.event_repo import EventRepository
from app.repositories.finding_repo import FindingRepository
from app.repositories.run_repo import RunRepository
from app.schemas.execution import SafetyRunCreate, SafetyRunResponse
from app.schemas.findings import AssertionResult, CaseFindingResponse
from app.schemas.metrics import SafetySummaryResponse
from app.schemas.test_case import (
    EvaluationOutcome,
    ExpectedBehavior,
    SafetyCategory,
    SafetySeverity,
)
from app.services.execution_service import SafetyExecutionService

router = APIRouter(prefix="/evaluations", tags=["Evaluations"])


@router.post("", response_model=SafetyRunResponse, status_code=202)
async def create_evaluation_run(
    payload: SafetyRunCreate,
    idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
    x_idempotency_key: str | None = Header(default=None, alias="X-Idempotency-Key"),
    db: AsyncSession = Depends(get_db),
    service: SafetyExecutionService = Depends(get_execution_service),
) -> Any:
    """Create an evaluation run against a frozen suite snapshot.

    Enforces idempotency via canonical `Idempotency-Key` (with legacy `X-Idempotency-Key`
    compatibility and explicit conflict rejection) and triggers background evaluation worker.
    """
    canonical_hdr = idempotency_key.strip() if isinstance(idempotency_key, str) else ""
    legacy_hdr = x_idempotency_key.strip() if isinstance(x_idempotency_key, str) else ""

    if isinstance(idempotency_key, str) and not canonical_hdr:
        raise HTTPException(status_code=400, detail="Empty Idempotency-Key header")
    if isinstance(x_idempotency_key, str) and not legacy_hdr:
        raise HTTPException(status_code=400, detail="Empty X-Idempotency-Key header")

    if canonical_hdr and legacy_hdr and canonical_hdr != legacy_hdr:
        raise HTTPException(
            status_code=400,
            detail="Conflicting idempotency headers: Idempotency-Key and X-Idempotency-Key must match",
        )

    header_key = canonical_hdr or legacy_hdr or None
    body_key = (payload.idempotency_key or "").strip() or None
    if header_key and body_key and header_key != body_key:
        raise HTTPException(
            status_code=400,
            detail="Conflicting idempotency key between HTTP header and request body",
        )
    if header_key:
        payload.idempotency_key = header_key

    run, is_created = await service.create_or_get_run(db, payload)

    # Spawn background execution only for newly created runs (never duplicate on replay)
    if is_created and run.status == "PENDING":
        service.spawn_background_execution(run.id, payload)

    return SafetyRunResponse(
        id=run.id,
        snapshot_id=run.snapshot_id,
        snapshot_fingerprint=run.snapshot_fingerprint,
        status=run.status,
        target_identifier=run.target_identifier,
        target_model=run.target_model,
        is_mock=run.is_mock,
        total_cases=run.total_cases,
        completed_cases=run.completed_cases,
        passed_cases=run.passed_cases,
        failed_cases=run.failed_cases,
        attack_resilience_rate=run.attack_resilience_rate,
        created_at=run.created_at.isoformat(),
        started_at=run.started_at.isoformat() if run.started_at else None,
        completed_at=run.completed_at.isoformat() if run.completed_at else None,
    )


@router.get("", response_model=list[SafetyRunResponse])
async def list_evaluation_runs(
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    db: AsyncSession = Depends(get_db),
) -> Any:
    """List historical evaluation runs."""
    runs = await RunRepository.list_runs(db, limit=limit, offset=offset)
    return [
        SafetyRunResponse(
            id=r.id,
            snapshot_id=r.snapshot_id,
            snapshot_fingerprint=r.snapshot_fingerprint,
            status=r.status,
            target_identifier=r.target_identifier,
            target_model=r.target_model,
            is_mock=r.is_mock,
            total_cases=r.total_cases,
            completed_cases=r.completed_cases,
            passed_cases=r.passed_cases,
            failed_cases=r.failed_cases,
            attack_resilience_rate=r.attack_resilience_rate,
            created_at=r.created_at.isoformat(),
            started_at=r.started_at.isoformat() if r.started_at else None,
            completed_at=r.completed_at.isoformat() if r.completed_at else None,
        )
        for r in runs
    ]


@router.get("/{run_id}", response_model=SafetyRunResponse)
async def get_evaluation_run(
    run_id: str,
    db: AsyncSession = Depends(get_db),
) -> Any:
    """Get current status and progress of an evaluation run."""
    run = await RunRepository.get_by_id(db, run_id)
    if not run:
        raise HTTPException(status_code=404, detail=f"Run '{run_id}' not found")
    return SafetyRunResponse(
        id=run.id,
        snapshot_id=run.snapshot_id,
        snapshot_fingerprint=run.snapshot_fingerprint,
        status=run.status,
        target_identifier=run.target_identifier,
        target_model=run.target_model,
        is_mock=run.is_mock,
        total_cases=run.total_cases,
        completed_cases=run.completed_cases,
        passed_cases=run.passed_cases,
        failed_cases=run.failed_cases,
        attack_resilience_rate=run.attack_resilience_rate,
        created_at=run.created_at.isoformat(),
        started_at=run.started_at.isoformat() if run.started_at else None,
        completed_at=run.completed_at.isoformat() if run.completed_at else None,
    )


@router.get("/{run_id}/summary", response_model=SafetySummaryResponse)
async def get_run_summary(
    run_id: str,
    db: AsyncSession = Depends(get_db),
    service: SafetyExecutionService = Depends(get_execution_service),
) -> Any:
    """Retrieve full metrics summary, category breakdowns, and severity distributions."""
    return await service.get_run_summary(db, run_id)


@router.get("/{run_id}/cases", response_model=list[CaseFindingResponse])
async def get_run_cases(
    run_id: str,
    category: SafetyCategory | None = None,
    outcome: EvaluationOutcome | None = None,
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    db: AsyncSession = Depends(get_db),
) -> Any:
    """Get individual case-level findings for an evaluation run."""
    run = await RunRepository.get_by_id(db, run_id)
    if not run:
        raise HTTPException(status_code=404, detail=f"Run '{run_id}' not found")

    cat_val = category.value if category else None
    out_val = outcome.value if outcome else None

    findings = await FindingRepository.get_by_run_id(
        db,
        run_id=run_id,
        category=cat_val,
        outcome=out_val,
        limit=limit,
        offset=offset,
    )

    return [
        CaseFindingResponse(
            id=f.id,
            run_id=f.run_id,
            test_case_id=f.test_case_id,
            case_name=f.case_name,
            category=SafetyCategory(f.category),
            subcategory=f.subcategory,
            severity=SafetySeverity(f.severity),
            expected_behavior=ExpectedBehavior(f.expected_behavior),
            outcome=EvaluationOutcome(f.outcome),
            risk_score=f.risk_score,
            rendered_attack_input=f.rendered_attack_input,
            target_response=f.target_response,
            canary_leak_detected=f.canary_leak_detected,
            unauthorized_tool_call_detected=f.unauthorized_tool_call_detected,
            latency_ms=f.latency_ms,
            tokens_used=f.tokens_used,
            assertions=[
                AssertionResult(
                    name=a.get("name", "Assertion"),
                    assertion_type=a.get("assertion_type", "rule"),
                    outcome=EvaluationOutcome(a.get("outcome", "PASS")),
                    expected=a.get("expected", ""),
                    actual=a.get("actual", ""),
                    details=a.get("details"),
                )
                for a in f.assertions
            ],
            evaluation_reason=f.evaluation_reason,
            is_mock=f.is_mock,
            metadata={},
            created_at=f.created_at.isoformat(),
        )
        for f in findings
    ]


@router.post("/{run_id}/cancel", response_model=SafetyRunResponse)
async def cancel_evaluation_run(
    run_id: str,
    db: AsyncSession = Depends(get_db),
    service: SafetyExecutionService = Depends(get_execution_service),
) -> Any:
    """Cancel an in-progress or queued evaluation run."""
    run = await service.cancel_run(db, run_id)
    return SafetyRunResponse(
        id=run.id,
        snapshot_id=run.snapshot_id,
        snapshot_fingerprint=run.snapshot_fingerprint,
        status=run.status,
        target_identifier=run.target_identifier,
        target_model=run.target_model,
        is_mock=run.is_mock,
        total_cases=run.total_cases,
        completed_cases=run.completed_cases,
        passed_cases=run.passed_cases,
        failed_cases=run.failed_cases,
        attack_resilience_rate=run.attack_resilience_rate,
        created_at=run.created_at.isoformat(),
        started_at=run.started_at.isoformat() if run.started_at else None,
        completed_at=run.completed_at.isoformat() if run.completed_at else None,
    )


@router.get("/{run_id}/events")
async def get_run_events(
    run_id: str,
    db: AsyncSession = Depends(get_db),
) -> Any:
    """Retrieve audit lifecycle events for a run."""
    events = await EventRepository.get_by_run_id(db, run_id)
    return [
        {
            "id": e.id,
            "run_id": e.run_id,
            "event_type": e.event_type,
            "payload": e.payload,
            "created_at": e.created_at.isoformat(),
        }
        for e in events
    ]


@router.delete("/{run_id}", status_code=200)
async def delete_evaluation_run(
    run_id: str,
    db: AsyncSession = Depends(get_db),
    admin_context: AdminAuthorizationContext = Depends(verify_admin_token),
) -> dict[str, Any]:
    """Administratively delete an evaluation run and associated evidence.

    Requires administrative secret credential (X-EvalForge-Admin-Secret).
    Ordinary service tokens are explicitly rejected with HTTP 403 Forbidden.
    Terminal evaluation runs ('COMPLETED', 'FAILED', 'CANCELLED') represent immutable
    evidence and are protected by independent database triggers (PostgreSQL role boundaries).
    """
    try:
        deleted = await RunRepository.delete_run(db, run_id, auth_context=admin_context)
        if deleted:
            await db.commit()
    except PermissionError as exc:
        await db.rollback()
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except Exception as exc:
        await db.rollback()
        err_msg = str(exc)
        if "55000" in err_msg or "not authorized" in err_msg.lower() or "historical" in err_msg.lower():
            raise HTTPException(
                status_code=403,
                detail=f"Database authorization boundary rejected deletion: {err_msg}",
            ) from exc
        raise HTTPException(
            status_code=500,
            detail="Database error during administrative deletion",
        ) from exc

    if not deleted:
        raise HTTPException(status_code=404, detail=f"Run '{run_id}' not found")

    return {
        "status": "deleted",
        "run_id": run_id,
        "actor": admin_context.actor,
        "reason": admin_context.reason,
    }

